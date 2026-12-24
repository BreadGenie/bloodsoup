// Calls on bad networks, for two workers under the same conditions, and a table of the medians.
//
// Usage: node tools/matrix.cjs <node_modules> <worker> [name=value ...]
//   against=<another worker, - for mediasoup's own>  rounds=3  seconds=18  size=640x360  jobs=1
//   only=<pattern of rows>  calls=vp8/simulcast,vp9/svc,av1/svc,h264/simple  browser=chromium
//   out=<file that every result is added to>  read=<such a file: print its table and run nothing>
//   calm=40  what percent of the time programs may wait for a CPU
// Both workers run at the same time, so that whatever else the machine does hits them alike, and
// take turns at starting first: the first one's call begins while the other's browser starts, which
// keeps the CPU busy just when Chromium measures its uplink. A round on a machine busier than `calm`
// says nothing about networks, so it is done again.
const { spawn } = require('node:child_process');
const { appendFileSync, readFileSync } = require('node:fs');
const path = require('node:path');
const [, , modules, worker, ...rest] = process.argv;
const opt = {
  against: '-', rounds: '3', seconds: '18', size: '640x360', jobs: '1', only: '', calls: 'vp8/simulcast', browser: 'chromium', out: path.join(__dirname, '../build/matrix.jsonl'), read: '', calm: '40',
  ...Object.fromEntries(rest.map(x => [x.slice(0, x.indexOf('=')), x.slice(x.indexOf('=') + 1)])),
};

/** Conditions that hold from the 5th to the 12th second. */
const spell = (...lines) => lines.map(([way, bad, good]) => `5 ${way} ${bad}; 12 ${way} ${good}`).join('; ') + '; 12 end';
const all = conditions => ['pub.up', 'pub.down', 'sub.up', 'sub.down'].map(way => `0 ${way} ${conditions}`).join('; ');
const narrow = rate => spell(['sub.down', `rate=${rate} queue=100`, 'rate=0']);
const outage = (page, s) => `5 ${page}.up out=1; 5 ${page}.down out=1; ${5 + s} ${page}.up out=0; ${5 + s} ${page}.down out=0; ${5 + s} end`;
const rows = {
  clean: { plan: '0 pub.up loss=0' },
  'up loss 2%': { plan: spell(['pub.up', 'loss=2', 'loss=0']) },
  'up loss 10%': { plan: spell(['pub.up', 'loss=10', 'loss=0']) },
  'up loss 20%': { plan: spell(['pub.up', 'loss=20', 'loss=0']) },
  'down loss 2%': { plan: spell(['sub.down', 'loss=2', 'loss=0']) },
  'down loss 10%': { plan: spell(['sub.down', 'loss=10', 'loss=0']) },
  'down loss 20%': { plan: spell(['sub.down', 'loss=20', 'loss=0']) },
  'up bursts 5% of 8': { plan: spell(['pub.up', 'loss=5 burst=8', 'loss=0 burst=1']) },
  'down bursts 5% of 8': { plan: spell(['sub.down', 'loss=5 burst=8', 'loss=0 burst=1']) },
  'rtt 100, loss 3%': { plan: all('delay=50') + '; ' + spell(['pub.up', 'loss=3', 'loss=0'], ['sub.down', 'loss=3', 'loss=0']) },
  'rtt 300, loss 3%': { plan: all('delay=150') + '; ' + spell(['pub.up', 'loss=3', 'loss=0'], ['sub.down', 'loss=3', 'loss=0']) },
  'rtt 600, loss 3%': { plan: all('delay=300') + '; ' + spell(['pub.up', 'loss=3', 'loss=0'], ['sub.down', 'loss=3', 'loss=0']) },
  'jitter 30': { plan: spell(['pub.up', 'jitter=30', 'jitter=0'], ['sub.down', 'jitter=30', 'jitter=0']) },
  'reorder 5%, dup 2%': { plan: spell(['pub.up', 'reorder=5 dup=2', 'reorder=0 dup=0'], ['sub.down', 'reorder=5 dup=2', 'reorder=0 dup=0']) },
  'down 2M': { plan: narrow(2000) },
  'down 1M': { plan: narrow(1000) },
  'down 500k': { plan: narrow(500) },
  'down 200k': { plan: narrow(200) },
  'down 3M 500k 3M': { plan: '0 sub.down rate=3000 queue=100; 5 sub.down rate=500; 12 sub.down rate=3000; 12 end' },
  'up 1M': { plan: spell(['pub.up', 'rate=1000 queue=100', 'rate=0']) },
  'sub out 1 s': { plan: outage('sub', 1) },
  'sub out 3 s': { plan: outage('sub', 3) },
  'sub out 10 s': { plan: outage('sub', 10), seconds: 25 },
  'pub out 1 s': { plan: outage('pub', 1) },
  'pub out 3 s': { plan: outage('pub', 3) },
  'pub out 10 s': { plan: outage('pub', 10), seconds: 25 },
  'start, loss 10%': { plan: '0 pub.up loss=10; 0 pub.down loss=10; 0 sub.up loss=10; 0 sub.down loss=10' },
  'start, down 2M': { plan: '0 sub.down rate=2000 queue=100' },
  'start, down 1M': { plan: '0 sub.down rate=1000 queue=100' },
  'start, down 500k': { plan: '0 sub.down rate=500 queue=100' },
  'ice restart, pub': { plan: '5 ice pub; 5 end', seconds: 14 },
  'ice restart, sub': { plan: '5 ice sub; 5 end', seconds: 14 },
  'pause consumer': { plan: '5 pause consumer; 8 resume consumer; 8 end', seconds: 14 },
  'pause producer': { plan: '5 pause producer; 8 resume producer; 8 end', seconds: 14 },
  'layers 0/0 and back': { plan: '5 layers 0/0; 9 layers 2/2; 9 end', seconds: 16, only: /simulcast|svc/ },
  'layers 1/1 and back': { plan: '5 layers 1/1; 9 layers 2/2; 9 end', seconds: 16, only: /simulcast|svc/ },
  'top layer off, on': { plan: '5 top off; 10 top on; 10 end', only: /simulcast/ },
  'two, one at 500k': { plan: '0 sub2.down rate=500 queue=100', args: ['subs=2'] },
  data: { plan: '0 pub.up loss=0', args: ['test=data'], once: true },
  'data, loss 10%': { plan: '0 pub.up loss=10; 0 pub.down loss=10; 0 sub.up loss=10; 0 sub.down loss=10', args: ['test=data'], once: true },
  'data, rtt 100, loss 2%': { plan: all('delay=50 loss=2'), args: ['test=data'], once: true },
};

const call = (bin, codec, mode, row) => new Promise(done => {
  const args = [path.join(__dirname, 'browser.cjs'), modules, bin, 'json=1', `browser=${opt.browser}`, `codec=${codec}`, `mode=${mode}`, `size=${opt.size}`, `seconds=${row.seconds ?? opt.seconds}`, `plan=${row.plan}`, ...(row.args ?? [])];
  const child = spawn('node', args, { stdio: ['ignore', 'pipe', 'pipe'], detached: true });
  let text = '';
  child.stdout.on('data', d => { text += d; });
  child.stderr.on('data', d => { text += d; });
  // The whole group, or a stuck browser outlives its call.
  const stop = setTimeout(() => { try { process.kill(-child.pid, 'SIGKILL'); } catch {} }, 180000);
  child.on('close', () => {
    clearTimeout(stop);
    const results = text.split('\n').filter(x => x.startsWith('RESULT ')).map(x => JSON.parse(x.slice(7)));
    done(results.length ? results : [{ sub: 'sub', failed: text.slice(-600) }]);
  });
});

/** Microseconds so far in which some program had to wait for a CPU. */
const waited = () => { try { return Number(/total=(\d+)/.exec(readFileSync('/proc/pressure/cpu', 'utf8'))[1]); } catch { return 0; } };
const wait = ms => new Promise(r => setTimeout(r, ms));
const pressure = async work => {
  const from = Date.now(), before = waited();
  const result = await work();
  return [result, (waited() - before) / (Date.now() - from) / 10];
};

const median = list => { const v = list.filter(x => typeof x === 'number').sort((a, b) => a - b); return v.length ? (v[(v.length - 1) >> 1] + v[v.length >> 1]) / 2 : null; };
const show = (list, key, digits) => {
  const values = list.map(x => x[key]);
  const never = values.filter(x => x === null).length;
  const m = median(values);
  return (m === null ? (never ? 'never' : '-') : m.toFixed(digits) + (never ? ` (${never} never)` : ''));
};

const table = records => {
  const order = Object.keys(rows);
  records.sort((a, b) => a.call.localeCompare(b.call) || order.indexOf(a.row) - order.indexOf(b.row));
  const groups = new Map();
  for (const r of records) {
    const key = [r.call, r.row, r.result.sub].join('|');
    if (!groups.has(key)) groups.set(key, { ours: [], theirs: [] });
    // What Chromium took its uplink to carry before the condition began. Below 1500 the top layer starves.
    groups.get(key)[r.ours ? 'ours' : 'theirs'].push({ ...r.result, began: r.result.uplink?.[3] });
  }
  const video = [['fps', 'fps', 1], ['kbit/s', 'kbps', 0], ['frozen s', 'frozen', 1], ['first s', 'first', 2], ['delay ms', 'delay', 0], ['1% over ms', 'late', 0], ['back s', 'recover', 1], ['full s', 'full', 1], ['resent up', 'upRepeated', 0], ['down', 'downRepeated', 0], ['keys up', 'upKeysAsked', 0], ['sound %', 'concealed', 1], ['width', 'width', 0], ['uplink', 'began', 0]];
  let head = '';
  for (const [key, g] of groups) {
    const [kind, row, sub] = key.split('|');
    const both = [...g.ours, ...g.theirs];
    const failed = l => { const n = l.filter(x => x.failed || x.stuck || x.data === false).length; return n ? ` ${n}/${l.length} BAD` : ''; };
    if (both.some(x => x.megabyte)) {
      const line = l => ['megabyte', 'once', 'once in order', 'small and reliable'].map(k => `${k} ${show(l.map(x => x[k] ?? {}), 'share', 2)} in ${show(l.map(x => x[k] ?? {}), 'seconds', 1)} s`).join(', ') + `, reopened ${show(l.map(x => x.again ?? {}), 'rounds', 0)}, longest ${show(l.map(x => x.again ?? {}), 'longest', 0)} ms` + failed(l);
      console.log(`${row}\n  ours   ${line(g.ours)}\n  theirs ${line(g.theirs)}`);
      continue;
    }
    if (head !== kind) {
      head = kind;
      console.log(`\n### ${kind}, ours / theirs\n\n| | ${video.map(x => x[0]).join(' | ')} | |\n|---|${video.map(() => '---|').join('')}---|`);
    }
    console.log(`| ${row}${sub === 'sub' ? '' : ' (' + sub + ')'} | ${video.map(([, k, d]) => show(g.ours, k, d) + ' / ' + show(g.theirs, k, d)).join(' | ')} | ${[failed(g.ours) && 'ours' + failed(g.ours), failed(g.theirs) && 'theirs' + failed(g.theirs)].filter(Boolean).join(', ')} |`);
  }
};

(async () => {
  if (opt.read) return table(readFileSync(opt.read, 'utf8').trim().split('\n').map(x => JSON.parse(x)));
  const records = [], todo = [];
  for (let round = 0; round < Number(opt.rounds); round++)
    for (const kind of opt.calls.split(','))
      for (const [name, row] of Object.entries(rows)) {
        if (!new RegExp(opt.only).test(name) || (row.only && !row.only.test(kind)) || (row.once && kind !== opt.calls.split(',')[0])) continue;
        todo.push([kind, name, row]);
      }
  const starts = new Map();
  const run = async () => {
    for (let next; (next = todo.shift());) {
      const [kind, name, row] = next;
      const [codec, mode] = kind.split('/');
      const bins = opt.against === 'none' ? [worker] : [worker, opt.against];
      while ((await pressure(() => wait(2000)))[1] > Number(opt.calm)) await wait(3000);
      const turn = (starts.get(kind + name) ?? Object.keys(rows).indexOf(name)) % bins.length;
      starts.set(kind + name, turn + 1);
      const [results, busy] = await pressure(async () => {
        const calls = [];
        for (let i = 0; i < bins.length; i++) { const k = (i + turn) % bins.length; calls[k] = call(bins[k], codec, mode, row); }
        return Promise.all(calls);
      });
      if (busy > Number(opt.calm) && (next[3] = (next[3] ?? 0) + 1) < 8) {
        console.error(`again later, machine busy ${Math.round(busy)}%: ${kind} ${name}`);
        todo.push(next);
        continue;
      }
      results.forEach((list, i) => {
        for (const result of list) {
          const record = { call: kind, row: name, ours: i === 0, first: i === turn, at: new Date().toISOString(), busy: Math.round(busy), result };
          records.push(record);
          appendFileSync(opt.out, JSON.stringify(record) + '\n');
          if (process.env.VERBOSE) console.log(kind, name, i ? 'theirs' : 'ours', JSON.stringify(result));
        }
      });
      console.error(`${todo.length} left, done ${kind} ${name}`);
    }
  };
  await Promise.all(Array.from({ length: Number(opt.jobs) }, run));
  table(records);
})();
