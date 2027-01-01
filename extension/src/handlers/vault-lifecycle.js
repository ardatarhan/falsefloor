// Message handlers extracted from the background switch: vault-lifecycle.
export function createVaultLifecycleHandlers(ctx) {
  const { DEFAULT_AUTO_LOCK_MINUTES, SETTINGS_VERSION, abortDeviceBind, api, armWatchdogForCurrentSession, base64ToBytes, bytesToBase64, canGrow, clearBiometric, clearKeyCache, clearSession, createBackup, createContainer, createDefaultDecoyVaultData, createEmptyVaultData, dailyBackup, decryptSlot, deriveDeviceSecret, destination, destroyAllContainers, enrollBiometric, exclusiveWrite, getBiometricStatus, getDeviceBindStatus, getLiveBrowserStats, getSessionDeviceSecretBytes, getStorageStatus, growVault, listBackups, loadContainer, loadMeta, lockVaultSafely, managerRequest, measureCapacity, performUnlock, persistCurrentSession, popupData, prepareDeviceBind, restoreVault, saveContainer, saveMeta, saveSessionToRam, scheduleAutoLock, setBackupPolicy, syncLiveBrowserState, unlockWithBiometric, unlockWithBiometricAndDevice, updateBadge, updateContainerSlot, verifyBoth } = ctx;
  const handlers = {};
  handlers['MANAGER_GET'] = handlers['MANAGER_STATUS'] = handlers['MANAGER_READ'] = handlers['MANAGER_CHANGE'] = handlers['EXTERNAL_STATUS'] = handlers['EXTERNAL_CHOOSE'] = handlers['EXTERNAL_DISABLE'] = handlers['COMPARE_BACKUP'] = async (msg, sender, upload) => {
      if (sender?.id !== api.runtime.id || sender.url?.split('#',1)[0] !== api.runtime.getURL('src/manager.html')) {
        throw new Error('Unauthorized sender.');
      }
      if (ctx.session.unlocked) ctx.session.managerRevision ??= ctx.session.base.revision;
      if (msg.type === 'MANAGER_STATUS') {
        return {ok:true, unlocked:ctx.session.unlocked, revision:ctx.session.managerRevision};
      }
      const owner = ctx.session;
      const check = () => {
        if (ctx.session !== owner || !owner.unlocked || ctx.lockInFlight) throw new Error('Vault is locked.');
      };
      check();
      if (msg.type === 'EXTERNAL_CHOOSE' || msg.type === 'EXTERNAL_DISABLE') {
        await verifyBoth(owner, msg);
        check();
      }
      return managerRequest(msg, owner, {check, persist:persistCurrentSession, deviceSecret:getSessionDeviceSecretBytes()});
  };

  handlers['GET_STATUS'] = async (msg, sender, upload) => {
      // Live-sync fresh cookies & history whenever popup opens so UI is always 100% up-to-date
      if (ctx.session.unlocked && ctx.session.slot === 'real') {
        await syncLiveBrowserState();
      }
      const storage = await getStorageStatus();
      const [meta, biometrics, deviceBind, liveStats] = await Promise.all([
        loadMeta(),
        getBiometricStatus(),
        getDeviceBindStatus(),
        ctx.session.unlocked ? getLiveBrowserStats() : Promise.resolve({ browserCookies: 0, browserHistory: 0 }),
      ]);
      return {
        ok: true,
        initialized: storage.exists,
        warning: ctx.lockWarning || ctx.backupWarning || storage.warning,
        unlocked: ctx.session.unlocked,
        storage,
        biometrics,
        deviceBind,
        liveStats,
        // Never expose slot name to prevent accidental leaks; popup treats real & decoy identically
        data: ctx.session.unlocked ? popupData(ctx.session.data) : null,
        failedAttempts: meta.failedAttempts,
        maxFailedAttempts: meta.maxFailedAttempts,
      };
  };

  handlers['GET_CAPACITY'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) throw new Error('Vault is locked.');
      const {base, data} = ctx.session;
      const stats = await measureCapacity(data, base.size / 2);
      return {ok:true, ...stats, size:base.size, maxContainerSize:base.maxContainerSize,
        managedBackups:base.managedBackups, canGrow:canGrow(base)};
  };

  handlers['GET_BACKUPS'] = async (msg, sender, upload) => {
      const base = ctx.session.unlocked ? ctx.session.base : await getStorageStatus();
      if (!base.managedBackups) throw new Error('Managed backups require a newer native host.');
      return {ok:true, ...await listBackups(base), warning:ctx.backupWarning};
  };

  handlers['CREATE_BACKUP'] = handlers['SET_BACKUP_POLICY'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.base.managedBackups) {
        throw new Error('Backup management is unavailable in this session.');
      }
      return exclusiveWrite(async () => {
        if (msg.type === 'CREATE_BACKUP') {
          const item = await createBackup(ctx.session.base, 'manual');
          return {ok:true, item, warning:item.externalWarning};
        }
        if (typeof msg.purgeOnPanic !== 'boolean') throw new Error('Select a backup policy.');
        const {base} = await verifyBoth(ctx.session, msg);
        await setBackupPolicy(base, msg.purgeOnPanic);
        return {ok:true};
      });
  };

  handlers['GROW_VAULT'] = async (msg, sender, upload) => {
      return exclusiveWrite(() => growVault(msg));
  };

  handlers['SETUP_VAULT'] = async (msg, sender, upload) => {
      const { realPassword, decoyPassword, maxFailedAttempts, panicWipeBrowserData } = msg;
      if (!realPassword || realPassword.length < 4) {
        return { ok: false, error: 'Master password must be at least 4 characters.' };
      }
      if (!decoyPassword || decoyPassword.length < 4) {
        return { ok: false, error: 'Secondary password must be at least 4 characters.' };
      }
      if (realPassword === decoyPassword) {
        return { ok: false, error: 'Master and secondary passwords must be different.' };
      }

      const maxAttempts = Math.max(2, Math.min(10, Number(maxFailedAttempts) || 3));
      const realData = createEmptyVaultData({
        settings: {
          settingsVersion: SETTINGS_VERSION,
          autoLockMinutes: DEFAULT_AUTO_LOCK_MINUTES,
          lockOnSleepEnabled: true,
          clipboardClearSeconds: 20,
          historyShieldEnabled: false,
          historyVaultEnabled: true,
          cookieVaultEnabled: true,
          panicWipeRealVault: true,
          panicWipeBrowserData: Boolean(panicWipeBrowserData),
          maxFailedAttempts: maxAttempts,
        },
      });
      const decoyData = createDefaultDecoyVaultData();

      await ctx.persistChain;
      const target = await destination(msg);
      if (target.bytes || ctx.session.unlocked || (await getDeviceBindStatus(target.mode)).enabled) {
        throw new Error('An existing vault or device binding was found. Setup cancelled.');
      }
      const container = await createContainer(realPassword, realData, decoyPassword, decoyData);
      const base = await saveContainer(container, {base:target});
      await saveMeta({
        failedAttempts: 0,
        maxFailedAttempts: maxAttempts,
        panicWipeRealVault: true,
        panicWipeBrowserData: Boolean(panicWipeBrowserData),
      });

      const now = Date.now();
      ctx.session = {
        unlocked: true,
        slot: 'real',
        password: realPassword,
        base,
        deviceSecretB64: null,
        data: realData,
        ephemeralDecoy: false,
        browserPid: 0,
        lastActivityAt: now,
        lastHeartbeatAt: now,
        ghostTabs: {},
      };
      await saveSessionToRam();
      ctx.lockWarning = null;
      try {
        await syncLiveBrowserState();
        clearTimeout(ctx.persistTimer);
        ctx.persistTimer = null;
        await persistCurrentSession();
      } catch (error) {
        ctx.lockWarning = `Vault created, initial sync incomplete: ${error.message}`;
      }
      await dailyBackup(ctx.session.base);
      await armWatchdogForCurrentSession();
      scheduleAutoLock();
      updateBadge();
      return { ok: true, data: popupData(ctx.session.data), warning:ctx.lockWarning || ctx.backupWarning };
  };

  handlers['UNLOCK'] = async (msg, sender, upload) => {
      return performUnlock(msg.password, null);
  };

  handlers['LOCK'] = async (msg, sender, upload) => {
      return lockVaultSafely();
  };

  handlers['CHANGE_PASSWORD'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const { target = 'primary', currentPassword, newPassword } = msg;
      if (!currentPassword || currentPassword !== ctx.session.password) {
        return { ok: false, error: 'Current password is incorrect.' };
      }
      if (!newPassword || newPassword.length < 4) {
        return { ok: false, error: 'New password must be at least 4 characters.' };
      }
      if (target === 'primary' && newPassword === currentPassword) {
        return { ok: false, error: 'New password cannot match the current password.' };
      }

      const { bytes } = await loadContainer(ctx.session.base);
      if (!bytes) {
        return { ok: false, error: 'Could not read vault file.' };
      }
      const deviceSecret = getSessionDeviceSecretBytes();

      if (target === 'primary') {
        // Prevent collision with the other slot's password
        const otherSlice =
          ctx.session.slot === 'real'
            ? bytes.subarray(bytes.length / 2)
            : bytes.subarray(0, bytes.length / 2);
        const collides = await decryptSlot(newPassword, otherSlice, { deviceSecret });
        if (collides) {
          return { ok: false, error: 'New password cannot match the other slot password.' };
        }

        // Verify current password genuinely decrypts the active slot on disk
        const activeSlice =
          ctx.session.slot === 'real'
            ? bytes.subarray(0, bytes.length / 2)
            : bytes.subarray(bytes.length / 2);
        const verified = await decryptSlot(currentPassword, activeSlice, { deviceSecret });
        if (!verified) {
          return { ok: false, error: 'Current password could not be verified against the vault file.' };
        }

        // Flush any pending timer and serialize through persistChain
        if (ctx.persistTimer) {
          clearTimeout(ctx.persistTimer);
          ctx.persistTimer = null;
        }
        const task = ctx.persistChain.then(async () => {
          const fresh = await loadContainer(ctx.session.base);
          if (!fresh.bytes) throw new Error('Could not read vault file.');
          ctx.session.data.updatedAt = Date.now();
          const updated = await updateContainerSlot(fresh.bytes, ctx.session.slot, newPassword, ctx.session.data, {
            deviceSecret,
          });
          ctx.session.base = await saveContainer(updated, {base:fresh, requireNative:Boolean(deviceSecret)});
          ctx.session.password = newPassword;
          clearKeyCache();
          await saveSessionToRam();
        });
        ctx.persistChain = task.catch(() => {});
        await task;

        // Clear stale Touch ID Keychain entry if enrolled so it doesn't hold the old password
        let bioCleared = false;
        if (ctx.session.slot === 'real') {
          const bio = await getBiometricStatus();
          if (bio.enrolled) {
            await clearBiometric();
            bioCleared = true;
          }
        }
        scheduleAutoLock();
        return { ok: true, bioCleared };
      }

      if (target === 'secondary') {
        if (newPassword === ctx.session.password) {
          return { ok: false, error: 'Secondary password cannot match the master password.' };
        }
        // Only modify Slot B when unlocked in Real Vault; in Decoy mode silently succeed
        if (ctx.session.slot === 'real') {
          const task = ctx.persistChain.then(async () => {
            const fresh = await loadContainer(ctx.session.base);
            if (!fresh.bytes) throw new Error('Could not read vault file.');
            const decoyData = msg.secondaryPassword && await decryptSlot(msg.secondaryPassword,
              fresh.bytes.subarray(fresh.bytes.length / 2), {deviceSecret});
            if (!decoyData) throw new Error('Secondary password is incorrect.');
            const updated = await updateContainerSlot(fresh.bytes, 'decoy', newPassword, decoyData, {
              deviceSecret,
            });
            ctx.session.base = await saveContainer(updated, {base:fresh, requireNative:Boolean(deviceSecret)});
            clearKeyCache();
            await saveSessionToRam();
          });
          ctx.persistChain = task.catch(() => {});
          await task;
        }
        scheduleAutoLock();
        return { ok: true, bioCleared: false };
      }

      return { ok: false, error: 'Invalid target.' };
  };

  handlers['ENABLE_DEVICE_BIND'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const { realPassword, decoyPassword } = msg;
      if (!realPassword || !decoyPassword) {
        return { ok: false, error: 'Enter both passwords.' };
      }
      if (realPassword === decoyPassword) {
        return { ok: false, error: 'Master and secondary passwords must be different.' };
      }
      const deviceBind = await getDeviceBindStatus();
      if (!deviceBind.available) {
        return { ok: false, error: 'Secure Enclave is not supported on this device.' };
      }
      if (deviceBind.enabled) {
        return { ok: false, error: 'Vault is already bound to this Mac.' };
      }

      if (ctx.persistTimer) {
        clearTimeout(ctx.persistTimer);
        ctx.persistTimer = null;
      }

      const task = ctx.persistChain.then(async () => {
        const fresh = await loadContainer(ctx.session.base);
        if (fresh.mode !== 'native' || !fresh.bytes) {
          throw new Error('Device binding requires the local disk vault (Native Host).');
        }
        if (ctx.session.slot !== 'real' || realPassword !== ctx.session.password) {
          throw new Error('Master password could not be verified.');
        }

        const slotA = fresh.bytes.subarray(0, fresh.bytes.length / 2);
        const slotB = fresh.bytes.subarray(fresh.bytes.length / 2);
        const [verifiedReal, decoyData] = await Promise.all([
          decryptSlot(realPassword, slotA, { deviceSecret: null }),
          decryptSlot(decoyPassword, slotB, { deviceSecret: null }),
        ]);
        if (!verifiedReal) {
          throw new Error('Master password could not be verified against the vault file.');
        }
        if (!decoyData) {
          throw new Error('Secondary password is incorrect.');
        }

        const seRes = await prepareDeviceBind();
        if (!seRes || !seRes.ok || !seRes.secret) {
          throw new Error(seRes?.error || 'Hardware verification was cancelled.');
        }
        const newSecretBytes = base64ToBytes(seRes.secret);
        if (newSecretBytes.length !== 32) {
          await abortDeviceBind(seRes.transactionId);
          throw new Error('Invalid device key generated.');
        }

        try {
          ctx.session.data.updatedAt = Date.now();
          const boundContainer = await createContainer(realPassword, ctx.session.data, decoyPassword, decoyData, {
            deviceSecret: newSecretBytes,
            slotSize: fresh.bytes.length / 2,
          });
          ctx.session.base = await saveContainer(boundContainer, {base:fresh,
            transactionId:seRes.transactionId, deviceKeyAction:'commit', requireNative:true});
        } catch (err) {
          await abortDeviceBind(seRes.transactionId);
          throw err;
        }

        clearKeyCache();
        ctx.session.deviceSecretB64 = seRes.secret;
        await saveSessionToRam();
      });
      ctx.persistChain = task.catch(() => {});
      await task;
      scheduleAutoLock();
      return { ok: true, deviceBind: { available: true, enabled: true } };
  };

  handlers['DISABLE_DEVICE_BIND'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      const { realPassword, decoyPassword } = msg;
      if (!realPassword || !decoyPassword) {
        return { ok: false, error: 'Enter both passwords.' };
      }
      if (realPassword === decoyPassword) {
        return { ok: false, error: 'Master and secondary passwords must be different.' };
      }
      const deviceBind = await getDeviceBindStatus();
      if (!deviceBind.enabled) {
        return { ok: false, error: 'Device binding is already disabled.' };
      }

      if (ctx.persistTimer) {
        clearTimeout(ctx.persistTimer);
        ctx.persistTimer = null;
      }

      const task = ctx.persistChain.then(async () => {
        const fresh = await loadContainer(ctx.session.base);
        if (fresh.mode !== 'native' || !fresh.bytes) {
          throw new Error('Could not read local disk vault.');
        }
        if (ctx.session.slot !== 'real' || realPassword !== ctx.session.password) {
          throw new Error('Master password could not be verified.');
        }

        let currentSecret = getSessionDeviceSecretBytes();
        if (!currentSecret) {
          const seRes = await deriveDeviceSecret();
          if (!seRes || !seRes.ok || !seRes.secret) {
            throw new Error(seRes?.error || 'Hardware verification was cancelled.');
          }
          currentSecret = base64ToBytes(seRes.secret);
        }

        const slotA = fresh.bytes.subarray(0, fresh.bytes.length / 2);
        const slotB = fresh.bytes.subarray(fresh.bytes.length / 2);
        const [verifiedReal, decoyData] = await Promise.all([
          decryptSlot(realPassword, slotA, { deviceSecret: currentSecret }),
          decryptSlot(decoyPassword, slotB, { deviceSecret: currentSecret }),
        ]);
        if (!verifiedReal) {
          throw new Error('Master password could not be verified against the vault file.');
        }
        if (!decoyData) {
          throw new Error('Secondary password is incorrect.');
        }

        ctx.session.data.updatedAt = Date.now();
        const portableContainer = await createContainer(realPassword, ctx.session.data, decoyPassword, decoyData, {
          deviceSecret: null,
          slotSize: fresh.bytes.length / 2,
        });
        ctx.session.base = await saveContainer(portableContainer, {base:fresh, deviceKeyAction:'clear', requireNative:true});

        clearKeyCache();
        ctx.session.deviceSecretB64 = null;
        await saveSessionToRam();
      });
      ctx.persistChain = task.catch(() => {});
      await task;
      scheduleAutoLock();
      return { ok: true, deviceBind: { available: deviceBind.available, enabled: false } };
  };

  handlers['BIO_ENROLL'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked || !ctx.session.password) {
        return { ok: false, error: 'Vault is locked.' };
      }
      if (ctx.session.slot !== 'real') {
        // Silently report success without overwriting real biometric state
        return { ok: true };
      }
      const res = await enrollBiometric(ctx.session.password);
      return res && res.ok ? { ok: true } : { ok: false, error: res?.error || 'Could not enable Touch ID.' };
  };

  handlers['BIO_CLEAR'] = async (msg, sender, upload) => {
      if (!ctx.session.unlocked) return { ok: false, error: 'Vault is locked.' };
      await clearBiometric();
      return { ok: true };
  };

  handlers['BIO_UNLOCK'] = async (msg, sender, upload) => {
      const deviceBind = await getDeviceBindStatus();
      if (deviceBind.enabled) {
        const res = await unlockWithBiometricAndDevice();
        if (!res || !res.ok || !res.secret || !res.deviceSecret) {
          return { ok: false, error: res?.error || 'Touch ID verification failed.' };
        }
        return performUnlock(res.secret, res.deviceSecret, true);
      }
      const bio = await unlockWithBiometric();
      if (!bio || !bio.ok || !bio.secret) {
        return { ok: false, error: bio?.error || 'Touch ID verification failed.' };
      }
      return performUnlock(bio.secret, null, true);
  };

  handlers['DOWNLOAD_BYTES'] = handlers['EXPORT_VAULT'] = async (msg, sender, upload) => {
      if (msg.type === 'DOWNLOAD_BYTES' && sender) throw new Error('Unauthorized sender.');
      if (!ctx.session.unlocked) throw new Error('Vault is locked.');
      const { bytes } = await loadContainer(ctx.session.base);
      if (!bytes) throw new Error('No vault available to export.');
      if (msg.type === 'DOWNLOAD_BYTES') return bytes;
      return { ok: true, b64: bytesToBase64(bytes) };
  };

  handlers['IMPORT_VAULT'] = handlers['RESTORE_BACKUP'] = async (msg, sender, upload) => {
      return exclusiveWrite(() => restoreVault(msg, upload));
  };

  handlers['RESET_ALL'] = async (msg, sender, upload) => {
      return exclusiveWrite(async () => {
        const base = await destination(msg);
        await destroyAllContainers(base);
        await clearSession();
        ctx.backupWarning = null;
        return {ok:true};
      });
  };

  return handlers;
}
