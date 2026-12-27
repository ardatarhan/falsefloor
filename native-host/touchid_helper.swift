import Foundation
import CryptoKit
import LocalAuthentication
import Security
import Vision
import ImageIO
import CoreImage
import Metal

let SERVICE = "com.nullvault.biometric"
let ACCOUNT = "vault"
let SE_HKDF_SALT = Data("keystone-se-device-bind-v1".utf8)
let SE_HKDF_INFO = Data("device-secret-32".utf8)

func printJSON(_ dict: [String: Any]) {
    if let data = try? JSONSerialization.data(withJSONObject: dict, options: []),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

func canUseBiometrics() -> (Bool, String) {
    let ctx = LAContext()
    var err: NSError?
    let ok = ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    let kind: String
    switch ctx.biometryType {
    case .touchID: kind = "Touch ID"
    case .faceID: kind = "Face ID"
    case .opticID: kind = "Optic ID"
    default: kind = "Biometric"
    }
    return (ok, kind)
}

func authenticateBiometric(reason: String) -> (Bool, String?) {
    let ctx = LAContext()
    ctx.localizedFallbackTitle = "" // Biometrics only; password fallback is in Falsefloor UI
    var err: NSError?
    guard ctx.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err) else {
        return (false, err?.localizedDescription ?? "Biometrics unavailable")
    }

    let sem = DispatchSemaphore(value: 0)
    var success = false
    var errMsg: String? = nil

    ctx.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, evalErr in
        success = ok
        if !ok {
            errMsg = evalErr?.localizedDescription ?? "Authentication failed"
        }
        sem.signal()
    }
    sem.wait()
    return (success, errMsg)
}

func keychainExists() -> Bool {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: SERVICE,
        kSecAttrAccount as String: ACCOUNT,
        kSecReturnAttributes as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    return status == errSecSuccess
}

func keychainSave(secret: String) -> OSStatus {
    keychainDelete()
    guard let data = secret.data(using: .utf8) else { return errSecParam }
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: SERVICE,
        kSecAttrAccount as String: ACCOUNT,
        kSecValueData as String: data,
        // Never syncs to iCloud Keychain; strictly local to this Mac while unlocked
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    ]
    return SecItemAdd(query as CFDictionary, nil)
}

func keychainRead() -> String? {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: SERVICE,
        kSecAttrAccount as String: ACCOUNT,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne
    ]
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess, let data = item as? Data else { return nil }
    return String(data: data, encoding: .utf8)
}

@discardableResult
func keychainDelete() -> OSStatus {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: SERVICE,
        kSecAttrAccount as String: ACCOUNT
    ]
    return SecItemDelete(query as CFDictionary)
}

func scanQRWithCoreImage(_ cgImg: CGImage) -> [String] {
    let ciImg = CIImage(cgImage: cgImg)
    let ctx = CIContext(options: [.useSoftwareRenderer: true])
    guard let detector = CIDetector(
        ofType: CIDetectorTypeQRCode,
        context: ctx,
        options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]
    ) else {
        return []
    }
    let features = detector.features(in: ciImg)
    return features.compactMap { ($0 as? CIQRCodeFeature)?.messageString }.filter { !$0.isEmpty }
}

func scanQRFromImageData(_ data: Data) -> [String] {
    guard let src = CGImageSourceCreateWithData(data as CFData, nil),
          let cgImg = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
        return []
    }
    // Try pure-CPU CoreImage first (fast, deterministic, and safe on headless macOS VMs);
    // fall back to Vision for angled/low-contrast QR codes when Metal is available.
    let ciCodes = scanQRWithCoreImage(cgImg)
    if !ciCodes.isEmpty {
        return ciCodes
    }
    if MTLCreateSystemDefaultDevice() != nil {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
        if (try? handler.perform([request])) != nil, let results = request.results {
            return results.compactMap { $0.payloadStringValue }.filter { !$0.isEmpty }
        }
    }
    return []
}

func deriveDeviceSecretB64(shared: SharedSecret) -> String {
    let sym = shared.hkdfDerivedSymmetricKey(
        using: SHA256.self,
        salt: SE_HKDF_SALT,
        sharedInfo: SE_HKDF_INFO,
        outputByteCount: 32
    )
    return sym.withUnsafeBytes { Data($0).base64EncodedString() }
}

func friendlyAuthError(_ err: Error) -> (String, Bool) {
    let ns = err as NSError
    if ns.domain == LAError.errorDomain {
        let code = LAError.Code(rawValue: ns.code)
        switch code {
        case .userCancel, .appCancel, .systemCancel:
            return ("Authentication cancelled.", true)
        case .biometryLockout:
            return ("Too many failed attempts. Verify with your Mac password.", false)
        case .authenticationFailed:
            return ("Hardware verification failed.", false)
        case .notInteractive:
            return ("Could not display authentication prompt.", false)
        default:
            break
        }
    }
    return (ns.localizedDescription, false)
}

func parseSeBlob(_ stdinData: Data) -> (Data, P256.KeyAgreement.PublicKey)? {
    guard let obj = try? JSONSerialization.jsonObject(with: stdinData) as? [String: Any],
          let seKeyB64 = obj["seKeyB64"] as? String,
          let peerPubB64 = obj["peerPubB64"] as? String,
          let seKeyData = Data(base64Encoded: seKeyB64),
          let peerPubData = Data(base64Encoded: peerPubB64),
          let peerPub = try? P256.KeyAgreement.PublicKey(rawRepresentation: peerPubData) else {
        return nil
    }
    return (seKeyData, peerPub)
}

func performSeDerive(seKeyData: Data, peerPub: P256.KeyAgreement.PublicKey, reason: String) -> Result<String, Error> {
    let ctx = LAContext()
    ctx.localizedReason = reason
    do {
        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: seKeyData,
            authenticationContext: ctx
        )
        let shared = try seKey.sharedSecretFromKeyAgreement(with: peerPub)
        return .success(deriveDeviceSecretB64(shared: shared))
    } catch {
        return .failure(error)
    }
}

let args = CommandLine.arguments
let cmd = args.count > 1 ? args[1] : "check"

switch cmd {
case "se-check":
    printJSON(["ok": true, "available": SecureEnclave.isAvailable])

case "se-create":
    guard SecureEnclave.isAvailable else {
        printJSON(["ok": false, "error": "Secure Enclave is not available on this device."])
        exit(1)
    }
    var cfErr: Unmanaged<CFError>?
    guard let ac = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        [.privateKeyUsage, .userPresence],
        &cfErr
    ) else {
        let msg = cfErr?.takeRetainedValue().localizedDescription ?? "Could not create access control."
        printJSON(["ok": false, "error": msg])
        exit(1)
    }
    do {
        let seKey = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: ac)
        let seKeyData = seKey.dataRepresentation
        let ephem = P256.KeyAgreement.PrivateKey()
        let peerPubData = ephem.publicKey.rawRepresentation
        let expectedShared = try ephem.sharedSecretFromKeyAgreement(with: seKey.publicKey)

        // Verify live round-trip unwrap with userPresence before returning the blob
        switch performSeDerive(
            seKeyData: seKeyData,
            peerPub: ephem.publicKey,
            reason: "Bind Falsefloor vault to this Mac"
        ) {
        case .success(let secretB64):
            let expectedB64 = deriveDeviceSecretB64(shared: expectedShared)
            guard secretB64 == expectedB64 else {
                printJSON(["ok": false, "error": "Hardware key verification mismatch."])
                exit(1)
            }
            printJSON([
                "ok": true,
                "secret": secretB64,
                "blob": [
                    "v": 1,
                    "seKeyB64": seKeyData.base64EncodedString(),
                    "peerPubB64": peerPubData.base64EncodedString()
                ]
            ])
        case .failure(let err):
            let (msg, cancelled) = friendlyAuthError(err)
            printJSON(["ok": false, "cancelled": cancelled, "error": msg])
            exit(1)
        }
    } catch {
        printJSON(["ok": false, "error": error.localizedDescription])
        exit(1)
    }

case "se-derive":
    guard SecureEnclave.isAvailable else {
        printJSON(["ok": false, "error": "Secure Enclave is not available on this device."])
        exit(1)
    }
    let stdinData = FileHandle.standardInput.readDataToEndOfFile()
    guard let (seKeyData, peerPub) = parseSeBlob(stdinData) else {
        printJSON(["ok": false, "error": "Device key file is missing or corrupted."])
        exit(1)
    }
    switch performSeDerive(seKeyData: seKeyData, peerPub: peerPub, reason: "Unlock Falsefloor") {
    case .success(let secretB64):
        printJSON(["ok": true, "secret": secretB64])
    case .failure(let err):
        let (msg, cancelled) = friendlyAuthError(err)
        printJSON(["ok": false, "cancelled": cancelled, "error": msg])
        exit(1)
    }

case "bio-se-unlock":
    guard keychainExists() else {
        printJSON(["ok": false, "error": "Touch ID is not enrolled"])
        exit(1)
    }
    guard SecureEnclave.isAvailable else {
        printJSON(["ok": false, "error": "Secure Enclave is not available on this device."])
        exit(1)
    }
    let stdinData = FileHandle.standardInput.readDataToEndOfFile()
    guard let (seKeyData, peerPub) = parseSeBlob(stdinData) else {
        printJSON(["ok": false, "error": "Device key file is missing or corrupted."])
        exit(1)
    }
    // Single hardware userPresence prompt unlocks both Secure Enclave secret and Keychain password
    switch performSeDerive(seKeyData: seKeyData, peerPub: peerPub, reason: "Unlock Falsefloor") {
    case .success(let deviceSecretB64):
        if let password = keychainRead() {
            printJSON(["ok": true, "secret": password, "deviceSecret": deviceSecretB64])
        } else {
            printJSON(["ok": false, "error": "Could not read Keychain item"])
            exit(1)
        }
    case .failure(let err):
        let (msg, cancelled) = friendlyAuthError(err)
        printJSON(["ok": false, "cancelled": cancelled, "error": msg])
        exit(1)
    }

case "scan-qr":
    let imgData = FileHandle.standardInput.readDataToEndOfFile()
    if imgData.isEmpty {
        printJSON(["ok": false, "codes": [], "error": "Empty image"])
        exit(1)
    }
    let codes = scanQRFromImageData(imgData)
    printJSON(["ok": true, "codes": codes])

case "check":
    let (avail, kind) = canUseBiometrics()
    let enrolled = avail ? keychainExists() : false
    printJSON(["ok": true, "available": avail, "enrolled": enrolled, "label": kind, "entryVerification": true])

case "verify-entry":
    let (verified, _) = authenticateBiometric(reason: "Falsefloor · Touch ID")
    printJSON(["ok": verified, "verified": verified])

case "enroll":
    let stdinData = FileHandle.standardInput.readDataToEndOfFile()
    let secret = String(data: stdinData, encoding: .utf8)?.trimmingCharacters(in: .newlines) ?? ""
    if secret.isEmpty {
        printJSON(["ok": false, "error": "Empty password"])
        exit(1)
    }
    let (authOk, authErr) = authenticateBiometric(reason: "Enable Touch ID for Falsefloor")
    guard authOk else {
        printJSON(["ok": false, "error": authErr ?? "Cancelled"])
        exit(1)
    }
    let st = keychainSave(secret: secret)
    if st == errSecSuccess {
        printJSON(["ok": true])
    } else {
        printJSON(["ok": false, "error": "Keychain error (\(st))"])
        exit(1)
    }

case "unlock":
    guard keychainExists() else {
        printJSON(["ok": false, "error": "Touch ID is not enrolled"])
        exit(1)
    }
    let (authOk, authErr) = authenticateBiometric(reason: "Unlock Falsefloor")
    guard authOk else {
        printJSON(["ok": false, "error": authErr ?? "Authentication cancelled"])
        exit(1)
    }
    if let secret = keychainRead() {
        printJSON(["ok": true, "secret": secret])
    } else {
        printJSON(["ok": false, "error": "Could not read Keychain item"])
        exit(1)
    }

case "clear":
    keychainDelete()
    printJSON(["ok": true])

default:
    printJSON(["ok": false, "error": "Unknown command"])
    exit(1)
}
