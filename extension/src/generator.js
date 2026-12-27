const alphabets = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~',
};

// Original, fixed-width bank: removing separators never merges two distinct choices.
const words = [...new Set(`
able acid acre afar aged airy aloe also alto apex arch area army atom aunt auto avid away axis
baby back bait bake bald ball balm band bank bark barn base bath bead beam bean bear beat beef bell belt bend best bike bird bite blue boat body boil bold bolt bond bone book boom boot bore born bowl brow buck bulb bull bump burn bush busy buzz
cafe cake calf call calm camp cane cape card care cart case cash cast cave cell chat chef chin chip chop city clay clip club coal coat code coil coin cold come cook cool copy corn cost crab crew crop crow cube curl cute
dare dark dash data dawn days deal dear deck deer deep desk dial dice dirt dish dive dock dome door dove down draw drop drum duck dune dusk dust duty
each earn east easy echo edge edit else epic even ever exam exit expo eyes
face fact fair fall farm fast fate fear feed feel fern file fill film find fine fire fish fist five flag flat flea flew flow foam fold food foot fork form fort four free frog from fuel full fund fuse
gain game gate gear gift girl give glad glow goat gold golf good gown gray grid grip grow gulf gust
hair half hall hand hang hard hare harp have hawk head heal hear heat heel held help herb high hill hint hold hole home hope horn host hour huge hunt hurt
icon idea inch into iron item jack jazz join joke jump jury just
keen keep kick kind king kiss kite knee knot know
lace lake lamp land lane last late leaf lean left lens lift like lime line link lion list live load lock loft long look loop lost love luck lung lynx
made mail main make many mark mask meal mean meat meet melt menu milk mill mind mint miss mist mode moon more move much mule must
name near neck need nest next nice nine node noon nose note
oath obey odds once only open oral over oval oven
pace pack page paid pain pair palm park part pass past path peak pear pick pine pink pipe plan play plum plus poem poet pond pool port post pull pure push
quiz race rain rank rate read real reef rest rice ride ring rise road rock role roof room root rope rose rule rush
safe sail salt same sand save seat seed seek seem seen self sell send ship shoe shop show side sign silk sing site size skin slow snow soap soft soil sold some song soon soul soup star stay step stop such suit surf swan swim
tail take talk tall team tell tent term test text than that then they thin tide tile time tiny tool town tree trip true tune turn twin type
unit upon used user vast very view vine vote
walk wall want warm wave ways wear week well west what when wide wild wind wine wing wire wish wolf wood word work wrap
yard year your zero zone zoom
acid ache acts ally amid aqua arts aura axle bays beak beet bent bias bill blew blot blow blur boss brew brim bulk buns buoy burr
caps cars cave chew claw clue coal colt cone cork cozy crib cups curb cyan dart date deaf dent desk diet disk doll drip dual dyed
ears eels envy eggs fade felt figs fins firm fits flax flip fogs font foul
gala gems germ gift glue gown grab grin hail haze hive hoof hook huts ibis idle inks isle jars jolt kelp keys kiwi lace lamb lava lazy
leap leek legs lens lids loaf loon loud lush maps mars maze mesh mild mile mine moss moth mows mugs navy neat nets news oats oils opal
pale paws peas peel pens perk pest pier pits pony pose pots puff pump ramp rare rays reed rice rind ripe roam ruby rugs rust sage seal
shed shim shin sift sink slim snap snug sock soda song sort spin stem stir sumo tack tape taxi teal tent toes tomb toss trek tube turf
twig undo very vest veil vows wake webs whip wink wool wren yoga zips
`.trim().split(/\s+/))];

function checkLength(length, min, max) {
  if (!Number.isInteger(length) || length < min || length > max) throw new RangeError('length');
}

// Draw an index into the exact space of possible outputs. Mask unused high
// bits before rejection so even a range just above a power of two is cheap.
function draw(count) {
  if (count === 1n) return {rank:0n, bits:0};
  const width = (count - 1n).toString(2).length;
  const bytes = new Uint8Array(Math.ceil(width / 8));
  let rank;
  do {
    crypto.getRandomValues(bytes);
    bytes[0] &= 255 >>> (bytes.length * 8 - width);
    rank = 0n;
    for (const byte of bytes) rank = (rank << 8n) | BigInt(byte);
  } while (rank >= count);
  return {rank, bits:count.toString(2).length - 1};
}

export function pin(length) {
  checkLength(length, 4, 20);
  const {rank, bits} = draw(10n ** BigInt(length));
  return {value:rank.toString().padStart(length, '0'), bits};
}

export function passphrase({length, separator = '-', capitalize = false}) {
  checkLength(length, 4, 16);
  const base = BigInt(words.length);
  let {rank, bits} = draw(base ** BigInt(length));
  const parts = [];
  for (let i = 0; i < length; i++) {
    const word = words[Number(rank % base)];
    parts.push(capitalize ? word[0].toUpperCase() + word.slice(1) : word);
    rank /= base;
  }
  return {value:parts.join(separator), bits};
}

export function password({length, groups, exclude = '', ambiguous = false}) {
  checkLength(length, 8, 128);
  if (!groups.length) throw new RangeError('groups');
  const blocked = exclude + (ambiguous ? '01IlOo|' : '');
  const pools = Array.from(new Set(groups), key => {
    if (!Object.hasOwn(alphabets, key)) throw new RangeError('groups');
    const pool = [...alphabets[key]].filter(char => !blocked.includes(char));
    if (!pool.length) throw new RangeError('exclude');
    return pool;
  });

  // ways[n][mask] counts suffixes of length n still needing the marked
  // groups. This avoids both biased forced positions and unbounded retries
  // when exclusions leave very few characters in a required group.
  const states = 1 << pools.length;
  const ways = [Array(states).fill(0n)];
  ways[0][0] = 1n;
  for (let n = 1; n <= length; n++) {
    const row = Array(states).fill(0n);
    for (let mask = 0; mask < states; mask++) {
      for (let i = 0; i < pools.length; i++) {
        row[mask] += BigInt(pools[i].length) * ways[n - 1][mask & ~(1 << i)];
      }
    }
    ways.push(row);
  }
  let missing = states - 1;
  let {rank, bits} = draw(ways[length][missing]);
  let value = '';
  for (let n = length - 1; n >= 0; n--) {
    for (let i = 0; i < pools.length; i++) {
      const next = missing & ~(1 << i);
      const suffixes = ways[n][next];
      const block = suffixes * BigInt(pools[i].length);
      if (rank < block) {
        value += pools[i][Number(rank / suffixes)];
        rank %= suffixes;
        missing = next;
        break;
      }
      rank -= block;
    }
  }
  return {value, bits};
}
