// The order in which the panel's commands run, and what happens when one
// fails: no Qt, so Node tests can load it (test/queue.test.js). Service.qml
// owns the queue array and the process that runs each job.
//
// A job is { command, id, label, group, step, last, done }. Jobs sharing a
// non-zero `group` are the steps of one change: when one fails, the steps
// after it are dropped without running. A job's `done(ok, step)` runs once
// per change: at its first failed step, or after its last step succeeds.

// One command on its own. `done(ok)` runs once it has exited.
function single(command, id, label, done) {
  return [{ command: command, id: id || "", label: label || "", group: 0, step: 0, last: true, done: done || null }]
}

// `cmds` as the steps of one change, numbered `group` (non-zero).
function steps(cmds, id, group, done) {
  var jobs = []
  for (var i = 0; i < cmds.length; i++)
    jobs.push({ command: cmds[i], id: id || "", label: "", group: group, step: i, last: i === cmds.length - 1, done: done || null })
  return jobs
}

function dropGroup(queue, group) {
  if (!group) return queue
  return queue.filter(function(job) { return job.group !== group })
}

// After `job` exited: the queue still to run, and whether its `done` is due.
function settle(queue, job, ok) {
  return {
    queue: ok ? queue : dropGroup(queue, job.group),
    fire: !!job.done && (!ok || job.last)
  }
}

// `done` for a settings change whose last step reconnects the tunnel
// (profile change(s), then `nmcli connection up`):
//   - every step ok: onConnected()
//   - an earlier step (the profile change) failed: nothing; the tunnel was
//     never touched
//   - the reconnect failed: the tunnel is down, so rollBack() puts the old
//     profile back and reconnects with it
function reconnectDone(stepCount, onConnected, rollBack) {
  return function(ok, step) {
    if (ok) { if (onConnected) onConnected(); return }
    if (step === stepCount - 1 && rollBack) rollBack()
  }
}

if (typeof module !== "undefined") {
  module.exports = {
    single: single,
    steps: steps,
    dropGroup: dropGroup,
    settle: settle,
    reconnectDone: reconnectDone
  }
}
