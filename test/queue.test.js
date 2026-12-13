// What runs, in what order, when a command fails: Queue.js driven the way
// Service.qml drives it, with the real command builders from Model.js and a
// fake runner whose exit codes each test scripts.
// Run: node test/queue.test.js
const assert = require("assert")
const M = require("../Model.js")
const Q = require("../Queue.js")

const HOME = "11111111-2222-3333-4444-555555555555"
const OTHER = "66666666-7777-8888-9999-000000000000"

// A connected full tunnel that can be switched to split (or back).
const mkt = (over) => Object.assign({
  id: "nm:home", name: "home", kind: "nm", uuid: HOME, device: "home", active: true,
  addresses: ["10.1.0.2/24"], dns: ["10.73.12.53"], dnsSearch: [], routes: ["192.168.1.0/24"],
  routeSpecs: ["192.168.1.0/24 10.1.0.1 50"], neverDefault: { v4: false, v6: false },
  familyOff: { v4: false, v6: true }, peers: [{ allowedIps: ["0.0.0.0/0"] }]
}, over || {})
const other = () => mkt({ id: "nm:other", name: "other", uuid: OTHER, device: "other" })

// Mirrors Service.qml's enqueue / enqueueSteps / changeAndReconnect /
// afterConnect and actionProcess.onExited. `fails(cmd)` says which commands
// exit non-zero.
function harness(fails) {
  let queue = []
  let seq = 0
  const ran = []
  const notified = []
  const h = {
    ran, notified,
    enqueue(cmd, id, done) { queue = queue.concat(Q.single(cmd, id, "", done)) },
    enqueueSteps(cmds, t, done) { if (cmds.length) queue = queue.concat(Q.steps(cmds, t ? t.id : "", ++seq, done)) },
    down(t) { h.enqueue(M.downCommand(t), t.id) },
    dropReplaced(t, replaced) { replaced.forEach(h.down); if (replaced.length) notified.push("replaced") },
    up(t, replaced) { h.enqueue(M.upCommand(t), t.id, (ok) => { if (ok) h.dropReplaced(t, replaced) }) },
    changeAndReconnect(t, cmds, undo, onConnected) {
      h.enqueueSteps(cmds, t, Q.reconnectDone(cmds.length, onConnected, undo.length === 0 ? null : () => {
        h.enqueueSteps(undo, t, (back) => { if (!back) notified.push("left down") })
      }))
    },
    run() {
      for (let guard = 0; queue.length > 0 && guard < 100; guard++) {
        const job = queue[0]
        queue = queue.slice(1)
        const ok = !fails(job.command)
        ran.push(job.command.slice(1, 3).join(" ") + (ok ? "" : " FAIL"))
        const next = Q.settle(queue, job, ok)
        queue = next.queue
        if (next.fire) job.done(ok, job.step)
      }
      return h
    }
  }
  return h
}
const isModify = (c) => c[1] === "connection" && c[2] === "modify"
const isUp = (c) => c[1] === "connection" && c[2] === "up"
const nth = (pred, n) => { let i = 0; return (c) => pred(c) && i++ === n }
const never = () => false

// "Route all traffic" on, as Service.setRouteAll does it for a connected tunnel.
function routeAllOn(h) {
  const t = mkt({ neverDefault: { v4: true, v6: true } })
  const full = Object.assign({}, t, { neverDefault: { v4: false, v6: false } })
  const replaced = M.routeConflicts(full, [t, other()])
  assert.deepStrictEqual(replaced.map((o) => o.name), ["other"])
  h.changeAndReconnect(t, M.routeAllCommands(t, true), M.routeAllUndoCommands(t, true), () => h.dropReplaced(t, replaced))
  return h.run()
}

// ---- route all traffic ----
{
  // Works: the other full tunnel goes only after the reconnect.
  const h = routeAllOn(harness(never))
  assert.deepStrictEqual(h.ran, ["connection modify", "connection up", "connection down"])
  assert.deepStrictEqual(h.notified, ["replaced"])
}
{
  // Review at 9d04279: the profile change fails. Nothing reconnects with the
  // old split profile, and the other full tunnel stays up.
  const h = routeAllOn(harness(isModify))
  assert.deepStrictEqual(h.ran, ["connection modify FAIL"])
  assert.deepStrictEqual(h.notified, [])
}
{
  // Review at 740895a: the reconnect fails. The other full tunnel stays up
  // and the profile is put back and reconnected.
  const h = routeAllOn(harness(nth(isUp, 0)))
  assert.deepStrictEqual(h.ran, ["connection modify", "connection up FAIL", "connection modify", "connection up"])
  assert.deepStrictEqual(h.notified, [])
}
{
  // ...and when even that fails, it says the tunnel is down.
  const h = routeAllOn(harness(isUp))
  assert.deepStrictEqual(h.ran, ["connection modify", "connection up FAIL", "connection modify", "connection up FAIL"])
  assert.deepStrictEqual(h.notified, ["left down"])
}
{
  // A failed rollback profile change is reported too.
  const secondModify = nth(isModify, 1)
  const h = routeAllOn(harness((c) => isUp(c) || secondModify(c)))
  assert.deepStrictEqual(h.ran.slice(-1), ["connection modify FAIL"])
  assert.deepStrictEqual(h.notified, ["left down"])
}

// ---- routes on a connected tunnel ----
function setRoutes(h, text) {
  const t = mkt()
  h.changeAndReconnect(t, M.routesCommands(t, text).commands, M.routesUndoCommands(t), null)
  return h.run()
}
{
  const h = setRoutes(harness(isModify), "10.73.12.0/24")
  assert.deepStrictEqual(h.ran, ["connection modify FAIL"])
}
{
  const h = setRoutes(harness(nth(isUp, 0)), "10.73.12.0/24")
  assert.deepStrictEqual(h.ran, ["connection modify", "connection up FAIL", "connection modify", "connection up"])
  assert.deepStrictEqual(h.notified, [])
}
{
  const h = setRoutes(harness(isUp), "10.73.12.0/24")
  assert.deepStrictEqual(h.notified, ["left down"])
}

// ---- clearing DNS servers (down, then up) ----
function clearDns(h) {
  const t = mkt()
  h.changeAndReconnect(t, M.dnsCommands(t, "").commands, M.dnsUndoCommands(t), null)
  return h.run()
}
{
  const h = clearDns(harness(never))
  assert.deepStrictEqual(h.ran, ["connection modify", "connection down", "connection up"])
}
{
  // The down fails: the tunnel is still up, so the up is dropped and
  // nothing is rolled back.
  const h = clearDns(harness((c) => c[2] === "down"))
  assert.deepStrictEqual(h.ran, ["connection modify", "connection down FAIL"])
  assert.deepStrictEqual(h.notified, [])
}
{
  const h = clearDns(harness(nth(isUp, 0)))
  assert.deepStrictEqual(h.ran, ["connection modify", "connection down", "connection up FAIL", "connection modify", "connection up"])
}

// ---- connecting a full tunnel (make before break) ----
{
  const t = mkt({ id: "nm:new", name: "new", uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", device: "new", active: false })
  const replaced = M.routeConflicts(t, [other()])
  const h = harness(never)
  h.up(t, replaced)
  h.run()
  assert.deepStrictEqual(h.ran, ["connection up", "connection down"])
  const f = harness(isUp)
  f.up(t, replaced)
  f.run()
  assert.deepStrictEqual(f.ran, ["connection up FAIL"])
  assert.deepStrictEqual(f.notified, [])
}

// ---- one failed change never cancels another ----
{
  const h = harness(nth(isModify, 0))
  const a = mkt()
  const b = other()
  h.enqueueSteps(M.routesCommands(a, "10.9.0.0/16").commands, a, null)
  h.enqueueSteps(M.routesCommands(b, "10.8.0.0/16").commands, b, null)
  h.enqueue(["nmcli", "connection", "modify", "uuid", OTHER, "connection.autoconnect", "no"], "")
  h.run()
  assert.deepStrictEqual(h.ran, ["connection modify FAIL", "connection modify", "connection up", "connection modify"])
}

// ---- Queue.js on its own ----
{
  const jobs = Q.steps([["a"], ["b"], ["c"]], "x", 7, null)
  assert.deepStrictEqual(jobs.map((j) => [j.group, j.step, j.last]), [[7, 0, false], [7, 1, false], [7, 2, true]])
  assert.deepStrictEqual(Q.dropGroup(jobs.concat(Q.single(["d"], "", "", null)), 7).map((j) => j.command), [["d"]])
  // Ungrouped jobs are never dropped by a failure.
  const lone = Q.single(["d"], "", "", null)
  assert.strictEqual(Q.settle(lone, Q.single(["e"], "", "", null)[0], false).queue.length, 1)
  // `done` fires once: not for a middle step that succeeds.
  const calls = []
  const g = Q.steps([["a"], ["b"]], "", 1, (ok, step) => calls.push([ok, step]))
  assert.strictEqual(Q.settle([g[1]], g[0], true).fire, false)
  assert.strictEqual(Q.settle([], g[1], true).fire, true)
  assert.strictEqual(Q.settle([g[1]], g[0], false).fire, true)
  assert.deepStrictEqual(Q.settle([g[1]], g[0], false).queue, [])
}

console.log("queue tests passed")
