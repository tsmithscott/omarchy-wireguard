import QtQuick
import Quickshell
import Quickshell.Io
import qs.Commons
import "Model.js" as Model

// Polls bin/wg-status, keeps the tunnel list, computes throughput, and runs
// toggles. Never needs root for NetworkManager tunnels; wg-quick tunnels go
// through pkexec, and live peer stats through an optional sudo helper.
// Nothing from the plugin folder is ever run as root by the plugin: the
// optional system files (peer stats helper, DNS hook) are installed by the
// user from a terminal, with the commands the panel copies.
Item {
  id: root

  property var settings: ({})
  // Panel binds this; while open we sample once a second and fetch peer stats.
  property bool panelOpen: false
  property string barLabelMode: "none"

  readonly property string pluginDir: String(Qt.resolvedUrl(".")).replace(/^file:\/\//, "").replace(/\/+$/, "")
  readonly property string statusScript: pluginDir + "/bin/wg-status"
  // Terminal commands for the optional root setup (see README).
  readonly property string peerStatsCommand: "sudo " + Util.shellQuote(pluginDir + "/bin/setup-peer-stats") + " " + Util.shellQuote(userName)
  readonly property string dnsFixCommand: "sudo " + Util.shellQuote(pluginDir + "/bin/setup-tunnel-dns")
  readonly property string sinceScript: pluginDir + "/bin/wg-since"
  readonly property string userName: Quickshell.env("USER") || Quickshell.env("LOGNAME") || ""

  readonly property int refreshIntervalSec: intSetting("refreshIntervalSec", 10, 3, 3600)
  readonly property var excludeInterfaces: listSetting("excludeInterfaces", "wt0")
  readonly property var wgQuickConfigs: listSetting("wgQuickConfigs", "")
  readonly property string defaultTunnel: String(setting("defaultTunnel", "") || "")
  readonly property string lastTunnel: String(setting("lastTunnel", "") || "")
  readonly property bool exclusive: setting("exclusive", false) === true
  readonly property bool notifyChanges: setting("notifyChanges", false) === true
  readonly property int historyWindowMs: 60000
  readonly property bool autoPublicIp: setting("autoPublicIp", true) !== false

  property bool nmAvailable: true
  property var snapshot: Model.emptySnapshot()
  property var tunnels: []
  property string _tunnelsSig: "[]"
  property var rates: ({})
  property real rxRate: 0
  property real txRate: 0
  property var history: []
  property var _throughput: null
  property string statsState: ""
  property bool _statsBlocked: false
  property var _upSince: ({})
  property var _lastActive: ({})
  property bool _haveFull: false

  // Optimistic state per tunnel id: true/false while a toggle catches up.
  property var pending: ({})
  property string actionStatus: ""
  property string lastError: ""
  // Exit address as seen from the internet: { ip, place, org } or null.
  property var publicIp: null
  property bool publicIpFailed: false
  property bool publicIpBusy: false
  property double _publicIpAt: 0
  property string _publicIpKey: ""
  // device → { rx, at }: when each interface last received anything.
  property var _rxSeen: ({})
  property double nowSec: Date.now() / 1000

  // System DNS (`omarchy dns`) makes NetworkManager drop per-tunnel DNS; the
  // dispatcher fix restores it. Only worth offering when some tunnel has DNS.
  readonly property bool dnsFixInstalled: snapshot.dnsFix === true
  // An administrator's own script at the hook's path: never offer to replace it.
  readonly property bool dnsFixForeign: snapshot.dnsFixForeign === true
  readonly property bool dnsFixNeeded: snapshot.globalDns === true && !dnsFixInstalled && !dnsFixForeign
    && tunnels.some(function(t) { return t.kind === "nm" && t.dns.length > 0 })
  // An older hook gives every tunnel "~." and ignores the DNS choice below.
  readonly property bool dnsFixOutdated: dnsFixInstalled && (snapshot.hookVersion || 0) < Model.DNS_HOOK_VERSION
    && dnsChoices.length > 0
  // Which tunnel answers lookups when several are up: a NetworkManager
  // profile with a negative dns-priority, or null for automatic.
  readonly property var dnsChoices: Model.dnsChoices(tunnels)
  readonly property var preferredDns: Model.preferredDnsTunnel(tunnels)
  readonly property var dnsCatchAll: Model.dnsCatchAll(activeTunnels)

  readonly property var activeTunnels: tunnels.filter(function(t) { return isActive(t) })
  readonly property bool anyActive: activeTunnels.length > 0
  readonly property var primary: anyActive ? activeTunnels[0] : null
  readonly property bool toggleable: tunnels.some(function(t) { return Model.canToggle(t) })
  readonly property bool busy: actionProcess.running || Object.keys(pending).length > 0
  readonly property string health: {
    var worst = "off"
    for (var i = 0; i < activeTunnels.length; i++) {
      var h = Model.tunnelHealth(activeTunnels[i], nowSec, rxQuietFor(activeTunnels[i]))
      if (h === "degraded") return "degraded"
      if (h === "ok" || worst === "off") worst = h
    }
    return worst
  }
  // Answers the IPC status() call, so it stays English.
  readonly property string statusText: {
    if (!anyActive) return "Disconnected"
    var names = activeTunnels.map(function(t) { return t.name })
    return "Connected: " + names.join(", ")
  }

  function setting(name, fallback) {
    var value = settings ? settings[name] : undefined
    return value === undefined || value === null ? fallback : value
  }

  function intSetting(name, fallback, min, max) {
    var n = parseInt(String(setting(name, fallback)), 10)
    if (!isFinite(n)) n = fallback
    return Math.max(min, Math.min(max, n))
  }

  function listSetting(name, fallback) {
    var raw = setting(name, fallback)
    var items = raw instanceof Array ? raw : String(raw || "").split(/[\s,]+/)
    var out = []
    for (var i = 0; i < items.length; i++) {
      var v = String(items[i] || "").trim()
      if (v !== "" && Model.isInterfaceName(v)) out.push(v)
    }
    return out
  }

  function isActive(t) {
    if (!t) return false
    var p = pending[t.id]
    return p === undefined ? t.active : p
  }

  function isPending(t) {
    return !!t && pending[t.id] !== undefined
  }

  function tunnelById(id) {
    for (var i = 0; i < tunnels.length; i++) if (tunnels[i].id === id) return tunnels[i]
    return null
  }

  function tunnelByName(name) {
    var n = String(name || "")
    for (var i = 0; i < tunnels.length; i++) if (tunnels[i].name === n || tunnels[i].device === n) return tunnels[i]
    return null
  }

  function rateFor(t) {
    if (!t || !t.device || !rates[t.device]) return { rx: 0, tx: 0 }
    return rates[t.device]
  }

  // Seconds since the tunnel's interface last received a byte; -1 if unknown.
  function rxQuietFor(t) {
    void nowSec
    if (!t || !t.device || !_rxSeen[t.device]) return -1
    return Math.max(0, (Date.now() - _rxSeen[t.device].at) / 1000)
  }

  function uptimeFor(t) {
    if (!t || !isActive(t) || !_upSince[t.id]) return -1
    return Math.max(0, (Date.now() - _upSince[t.id]) / 1000)
  }

  // Tunnels that were up before the shell started, or reconnected between
  // two polls, have no start time we watched. NetworkManager logs each
  // activation, so ask the journal (bin/wg-since) once for those.
  property var _sinceTried: ({})

  function lookupStartTimes() {
    if (sinceProcess.running || actionProcess.running || _queue.length > 0 || Object.keys(pending).length > 0) return
    var now = Date.now()
    var devices = []
    var tried = Object.assign({}, _sinceTried)
    for (var i = 0; i < tunnels.length; i++) {
      var t = tunnels[i]
      if (t.kind !== "nm" || !t.active || _upSince[t.id] || !Model.isInterfaceName(t.device)) continue
      if (tried[t.id] && now - tried[t.id] < 300000) continue
      tried[t.id] = now
      devices.push(t.device)
    }
    if (devices.length === 0) return
    _sinceTried = tried
    sinceProcess.command = ["bash", sinceScript].concat(devices)
    sinceProcess.running = true
  }

  // A settings change that reconnects the tunnel restarts its uptime; the
  // journal has the new activation once the reconnect is done.
  function forgetStart(t) {
    var s = Object.assign({}, _upSince)
    delete s[t.id]
    _upSince = s
    var tried = Object.assign({}, _sinceTried)
    delete tried[t.id]
    _sinceTried = tried
  }

  function reconnects(cmds) {
    return cmds.some(function(c) { return c[1] === "connection" && c[2] === "up" })
  }

  // ---- polling -----------------------------------------------------------

  function refresh(full) {
    var wantFull = full === true || !_haveFull
    if (statusProcess.running) {
      if (wantFull) _fullQueued = true
      return
    }
    _statusFull = wantFull
    var cmd = ["bash", statusScript, wantFull ? "full" : "fast"]
    if (wantFull && !_statsBlocked) cmd.push("stats")
    statusProcess.command = cmd
    statusProcess.running = true
    watchdog.restart()
  }

  property bool _statusFull: false
  property bool _fullQueued: false

  function applySnapshot(raw) {
    var next = Model.parseSnapshot(raw)
    var merged = Model.mergeSnapshot(snapshot, next)
    snapshot = merged
    if (next.full) {
      _haveFull = true
      statsState = next.stats
      // A helper that exists but sudo refuses would log an auth failure on
      // every poll; stop asking until the user re-runs setup.
      if (next.stats === "fail") _statsBlocked = true
    }

    var now = Date.now()
    var tp = Model.throughput(_throughput, merged.ifaces, now)
    _throughput = tp
    rates = tp.rates

    var built = Model.buildTunnels(merged, { excludeInterfaces: excludeInterfaces, wgQuickConfigs: wgQuickConfigs })
    var sig = JSON.stringify(built)
    if (sig !== _tunnelsSig) {
      _tunnelsSig = sig
      tunnels = built
    }

    var rx = 0, tx = 0
    var since = Object.assign({}, _upSince)
    var nowActive = {}
    for (var i = 0; i < built.length; i++) {
      var t = built[i]
      if (t.active) {
        nowActive[t.id] = true
        var r = tp.rates[t.device]
        if (r) { rx += r.rx; tx += r.tx }
        // Only time tunnels we watched come up; one already up when the
        // shell started has an unknown start.
        if (!since[t.id] && _lastActive[t.id] === false) since[t.id] = now
      } else {
        delete since[t.id]
      }
    }
    for (var j = 0; j < built.length; j++) {
      var tt = built[j]
      var was = _lastActive[tt.id]
      if (was !== undefined && was !== tt.active) notifyChange(tt, tt.active)
    }
    var lastActive = {}
    for (var k = 0; k < built.length; k++) lastActive[built[k].id] = !!nowActive[built[k].id]
    _lastActive = lastActive
    _upSince = since

    var seen = {}
    for (var d in merged.ifaces) {
      var cur = merged.ifaces[d]
      var old = _rxSeen[d]
      // First sight counts as "now": quiet time is measured from when we
      // started watching, never guessed backwards.
      seen[d] = old && old.rx === cur.rx ? old : { rx: cur.rx, at: now }
    }
    _rxSeen = seen

    // The exit address changes when tunnels come or go, or one stops routing
    // everything; re-check once the routes have settled.
    var key = built.filter(function(b) { return nowActive[b.id] })
      .map(function(b) { return b.id + (Model.routesAll(b) ? "*" : "") }).sort().join(",")
    if (key !== _publicIpKey) {
      var first = _publicIpKey === "" && _publicIpAt === 0
      _publicIpKey = key
      if (autoPublicIp && _haveFull) {
        if (!first) publicIp = null
        publicIpDelay.restart()
      }
    }
    if (next.full) Qt.callLater(lookupStartTimes)
    rxRate = rx
    txRate = tx
    history = Model.trimHistory(Model.pushHistory(history, { rx: rx, tx: tx, at: now }, 120), now, historyWindowMs + 2000)
    nowSec = now / 1000

    // Drop optimistic overrides once reality matches (or the tunnel vanished).
    var p = Object.assign({}, pending)
    var changed = false
    for (var id in p) {
      var found = tunnelById(id)
      if (!found || found.active === p[id] || (pendingSince[id] && now - pendingSince[id] > 30000)) {
        delete p[id]
        changed = true
      }
    }
    if (changed) pending = p
  }

  property var pendingSince: ({})

  function notifyChange(t, up) {
    if (!notifyChanges) return
    Quickshell.execDetached(["notify-send", "-a", "WireGuard", "-i", "network-vpn",
      up ? "WireGuard connected" : "WireGuard disconnected", String(t.name || "")])
  }

  // Always shown (unlike notifyChanges): a tunnel going down because another
  // came up should never be silent.
  function notifyReplaced(t, names) {
    Quickshell.execDetached(["notify-send", "-a", "WireGuard", "-i", "network-vpn",
      "WireGuard: switched to " + String(t.name || ""),
      "Disconnected " + names.join(", ") + ": both route all traffic, so only one can be up."])
  }

  // ---- actions -----------------------------------------------------------

  function setPending(t, value) {
    var p = Object.assign({}, pending)
    p[t.id] = value
    pending = p
    var s = Object.assign({}, pendingSince)
    s[t.id] = Date.now()
    pendingSince = s
  }

  function clearPending(id) {
    var p = Object.assign({}, pending)
    delete p[id]
    pending = p
  }

  property var _queue: []
  property int _stepsSeq: 0

  // One command. `done(ok)`, if given, runs once it has exited: ok is true
  // for exit status 0.
  function enqueue(command, tunnelId, label, done) {
    if (!command || command.length === 0) return
    _push([{ command: command, id: tunnelId || "", label: label || "", group: 0, step: 0, last: true, done: done || null }])
  }

  // Runs `cmds` in order as one change to `t`, stopping at the first that
  // fails: the steps after it are dropped without running. `done(ok, step)`
  // runs exactly once: ok when every step succeeded, otherwise with the
  // index of the step that failed.
  function enqueueSteps(cmds, t, done) {
    if (!cmds || cmds.length === 0) return
    var group = ++_stepsSeq
    var id = t ? t.id : ""
    var jobs = []
    for (var i = 0; i < cmds.length; i++)
      jobs.push({ command: cmds[i], id: id, label: "", group: group, step: i, last: i === cmds.length - 1, done: done || null })
    _push(jobs)
  }

  function _push(jobs) {
    _queue = _queue.concat(jobs)
    runNext()
  }

  function dropGroup(group) {
    if (!group) return
    _queue = _queue.filter(function(job) { return job.group !== group })
  }

  function runNext() {
    if (actionProcess.running || _queue.length === 0) return
    var q = _queue.slice()
    var job = q.shift()
    _queue = q
    actionProcess.job = job
    actionProcess.command = job.command
    if (job.label !== "") actionStatus = job.label
    actionProcess.running = true
  }

  // Tunnels that have to go once `t` routes all traffic: every other
  // active one when "exclusive" is on, otherwise only the other full tunnels
  // of the same address family (split tunnels are left alone).
  function replacedBy(t) {
    var others = exclusive
      ? activeTunnels.filter(function(o) { return o.id !== t.id })
      : Model.routeConflicts(t, activeTunnels)
    return others.filter(function(o) { return Model.canToggle(o) })
  }

  // Make before break: the tunnels `t` replaces stay up until `t` is
  // connected, so a failed connection never leaves traffic on the normal
  // network. Nothing changes when it doesn't connect.
  function afterConnect(t, replaced) {
    return function(ok) { if (ok) dropReplaced(t, replaced) }
  }

  function dropReplaced(t, replaced) {
    for (var i = 0; i < replaced.length; i++) down(replaced[i])
    if (replaced.length > 0) notifyReplaced(t, replaced.map(function(o) { return o.name }))
  }

  function up(t) {
    if (!Model.canToggle(t) || isActive(t)) return
    // Two full tunnels would fight over the default route, so the new one
    // replaces the old, once it is up.
    var replaced = replacedBy(t)
    setPending(t, true)
    rememberLast(t)
    enqueue(Model.upCommand(t), t.id, "", afterConnect(t, replaced))
  }

  function down(t) {
    if (!Model.canToggle(t) || !isActive(t)) return
    setPending(t, false)
    enqueue(Model.downCommand(t), t.id)
  }

  function toggleTunnel(t) {
    if (!Model.canToggle(t)) return
    if (isActive(t)) down(t)
    else up(t)
  }

  function preferredTunnel() {
    var names = [defaultTunnel, lastTunnel]
    for (var i = 0; i < names.length; i++) {
      var t = names[i] !== "" ? tunnelByName(names[i]) : null
      if (t && Model.canToggle(t)) return t
    }
    for (var j = 0; j < tunnels.length; j++) if (Model.canToggle(tunnels[j])) return tunnels[j]
    return null
  }

  // Master switch: everything we can turn off goes off; otherwise bring up
  // the default (or last used, or first) tunnel.
  function toggleAll() {
    var downable = activeTunnels.filter(function(t) { return Model.canToggle(t) })
    if (downable.length > 0) {
      for (var i = 0; i < downable.length; i++) down(downable[i])
      return
    }
    var t = preferredTunnel()
    if (t) up(t)
  }

  function upByName(name) { var t = tunnelByName(name); if (t) up(t); return t ? "ok" : "unknown tunnel" }
  function downByName(name) { var t = tunnelByName(name); if (t) down(t); return t ? "ok" : "unknown tunnel" }

  function setAutoconnect(t, on) {
    if (!t || t.kind !== "nm") return
    enqueue(["nmcli", "connection", "modify", "uuid", t.uuid, "connection.autoconnect", on ? "yes" : "no"], "")
  }

  function rememberLast(t) {
    if (!t || t.name === lastTunnel) return
    root.persist({ lastTunnel: t.name })
  }

  // Set by the Panel: writes keys back into this widget's shell.json entry.
  property var persist: function(values) {}

  function importConfig() {
    if (importProcess.running) return
    importProcess.running = true
  }

  // The plugin never elevates its own files: it copies the setup command
  // for the user to run in a terminal, and shows `message` meanwhile. The
  // next poll notices once the files are installed.
  function copySetupCommand(command, message) {
    if (command === "" || userName === "") return
    _statsBlocked = false
    copy(command)
    lastError = ""
    actionStatus = message
    setupNote.restart()
  }

  // Make `t` the tunnel whose DNS answers every lookup while it is up, or pass
  // null to go back to automatic (every full-DNS tunnel is asked, first
  // answer wins). Stored as NetworkManager's own ipv4/ipv6.dns-priority.
  function setPreferredDns(t) {
    enqueueSteps(Model.preferDnsCommands(tunnels, t), null, null)
  }

  // Settings changes that reconnect a connected tunnel run as one group of
  // steps (profile change, then reconnect), so a failed change never
  // reconnects. If the reconnect itself (the last step) fails, the tunnel
  // is down: `undo` puts the profile back as it was and brings it up with
  // that. Should even that fail, a notification says the tunnel is down,
  // so traffic it carried doesn't silently move to the normal network.
  // `onConnected` runs once the change is connected.
  function changeAndReconnect(t, cmds, undo, onConnected) {
    var steps = cmds.length
    enqueueSteps(cmds, t, function(ok, step) {
      if (ok) { if (onConnected) onConnected(); return }
      if (step !== steps - 1 || undo.length === 0) return
      setPending(t, true)
      enqueueSteps(undo, t, function(back) { if (!back) notifyLeftDown(t) })
    })
  }

  // Always shown, like notifyReplaced.
  function notifyLeftDown(t) {
    Quickshell.execDetached(["notify-send", "-a", "WireGuard", "-u", "critical", "-i", "network-vpn",
      "WireGuard: " + String(t.name || "") + " is disconnected",
      "A settings change failed and the tunnel couldn't reconnect. " +
      (Model.routesAll(t) ? "Traffic it carried now uses your normal network." : "Reconnect it from the panel.")])
  }

  // Per-tunnel options from the panel. Each returns { bad, off }: entries it
  // couldn't parse, and ones for an address family the profile has switched
  // off. Nothing is changed when either is non-empty.
  // A profile change and the reconnect or reapply after it run as one
  // group: if the change fails, the tunnel isn't reconnected.
  function setDnsServers(t, text) {
    var r = Model.dnsCommands(t, text)
    if (reconnects(r.commands)) {
      // Clearing them takes the tunnel down and up again.
      forgetStart(t)
      setPending(t, true)
      changeAndReconnect(t, r.commands, Model.dnsUndoCommands(t), null)
    } else {
      enqueueSteps(r.commands, t, null)
    }
    return r
  }

  function setRoutes(t, text) {
    var r = Model.routesCommands(t, text)
    if (r.commands.length > 0 && isActive(t)) setPending(t, true)
    if (reconnects(r.commands)) {
      forgetStart(t)
      changeAndReconnect(t, r.commands, Model.routesUndoCommands(t), null)
    } else {
      enqueueSteps(r.commands, t, null)
    }
    return r
  }

  // "all" | "domains" (with the domains typed into the panel).
  function setDnsScope(t, scope, text) {
    var r = Model.dnsScopeCommands(t, scope, text)
    enqueueSteps(r.commands, t, null)
    return r
  }

  // "Route all traffic": off keeps only the tunnel's own networks (and the
  // extra routes) on it. Turning it back on for a connected tunnel can clash
  // with another full tunnel, which then goes down as in up().
  function setRouteAll(t, on) {
    var cmds = Model.routeAllCommands(t, on)
    if (cmds.length === 0) return
    if (!isActive(t) || !reconnects(cmds)) {
      enqueueSteps(cmds, t, null)
      return
    }
    // Connected: change the profile, reconnect, and only then drop the other
    // full tunnels it replaces (see changeAndReconnect). If the change or
    // the reconnect fails, the others stay up.
    var full = Object.assign({}, t, { neverDefault: { v4: false, v6: false } })
    var replaced = on && !exclusive
      ? Model.routeConflicts(full, activeTunnels).filter(function(o) { return Model.canToggle(o) })
      : []
    setPending(t, true)
    forgetStart(t)
    changeAndReconnect(t, cmds, Model.routeAllUndoCommands(t, on), function() { dropReplaced(t, replaced) })
  }

  function checkPublicIp() {
    if (publicIpProcess.running) return
    publicIpBusy = true
    publicIpProcess.running = true
  }

  function removeTunnel(t) {
    if (!Model.canRemove(t)) return
    if (t.kind === "nm") {
      clearPending(t.id)
      enqueue(Model.removeCommand(t), "")
      return
    }
    // wg-quick: the .conf is root-owned; just stop listing it.
    var keep = wgQuickConfigs.filter(function(n) { return n !== t.name })
    persist({ wgQuickConfigs: keep.join(", ") })
  }

  function copy(text) {
    var value = String(text || "")
    if (value === "") return
    Quickshell.execDetached(["bash", "-c", "printf %s " + Util.shellQuote(value) + " | wl-copy"])
  }

  function elide(text) {
    var value = String(text || "").replace(/\s+/g, " ").trim()
    return value.length > 160 ? value.substring(0, 157) + "…" : value
  }

  // ---- timers & processes -----------------------------------------------

  Timer {
    id: fastTimer
    interval: root.panelOpen ? 1000 : (root.barLabelMode === "speed" ? 2000 : 5000)
    repeat: true
    running: true
    triggeredOnStart: true
    onTriggered: root.refresh(false)
  }

  Timer {
    id: fullTimer
    interval: (root.panelOpen ? Math.min(root.refreshIntervalSec, 5) : root.refreshIntervalSec) * 1000
    repeat: true
    running: true
    onTriggered: root.refresh(true)
  }

  Timer {
    id: delayedRefresh
    interval: 700
    onTriggered: root.refresh(true)
  }

  Timer {
    id: watchdog
    interval: 12000
    onTriggered: if (statusProcess.running) statusProcess.running = false
  }

  Timer {
    id: statusClear
    interval: 4000
    onTriggered: { root.actionStatus = ""; }
  }

  // Long enough to read the copied command.
  Timer {
    id: setupNote
    interval: 15000
    onTriggered: { root.actionStatus = ""; }
  }

  onPanelOpenChanged: if (panelOpen) {
    refresh(true)
    if (autoPublicIp && Date.now() - _publicIpAt > 60000) checkPublicIp()
  }

  Timer {
    id: publicIpDelay
    interval: 2500
    onTriggered: root.checkPublicIp()
  }
  onExcludeInterfacesChanged: if (_haveFull) refresh(true)
  onWgQuickConfigsChanged: if (_haveFull) refresh(true)

  Process {
    id: statusProcess
    stdout: StdioCollector { id: statusOut; waitForEnd: true }
    onExited: function(exitCode) {
      if (exitCode === 0) root.applySnapshot(String(statusOut.text || ""))
      if (root._fullQueued) {
        root._fullQueued = false
        Qt.callLater(function() { root.refresh(true) })
      }
    }
  }

  Process {
    id: actionProcess
    property var job: null
    stdout: StdioCollector { id: actionOut; waitForEnd: true }
    stderr: StdioCollector { id: actionErr; waitForEnd: true }
    onExited: function(exitCode) {
      var job = actionProcess.job || {}
      actionProcess.job = null
      if (exitCode !== 0) {
        root.dropGroup(job.group)
        if (job.id) root.clearPending(job.id)
        // pkexec exits 126 when the user dismisses the prompt.
        root.lastError = exitCode === 126 ? "" : root.elide(String(actionErr.text || actionOut.text || "Command failed"))
      } else {
        root.lastError = ""
      }
      // A group's `done` runs at its first failure or after its last step.
      if (job.done && (exitCode !== 0 || job.last)) job.done(exitCode === 0, job.step)
      root.actionStatus = ""
      delayedRefresh.restart()
      Qt.callLater(root.runNext)
    }
  }

  Process {
    id: importProcess
    // The chooser, then nmcli import; the profile is named after the file.
    command: ["bash", "-c",
      "f=$(omarchy-file-select --title 'Import WireGuard config' --extensions conf) || exit 0; " +
      "[ -n \"$f\" ] || exit 0; nmcli connection import type wireguard file \"$f\""]
    stdout: StdioCollector { id: importOut; waitForEnd: true }
    stderr: StdioCollector { id: importErr; waitForEnd: true }
    onExited: function(exitCode) {
      var out = String(importOut.text || "").trim()
      if (exitCode !== 0) root.lastError = root.elide(String(importErr.text || "Import failed"))
      else if (out !== "") { root.lastError = ""; root.actionStatus = root.elide(out); statusClear.restart() }
      delayedRefresh.restart()
    }
  }

  Process {
    id: sinceProcess
    stdout: StdioCollector { id: sinceOut; waitForEnd: true }
    onExited: function(exitCode) {
      var found = Model.parseActivations(String(sinceOut.text || ""))
      var since = Object.assign({}, root._upSince)
      var now = Date.now()
      var changed = false
      for (var i = 0; i < root.tunnels.length; i++) {
        var t = root.tunnels[i]
        var at = found[t.device]
        if (!t.active || since[t.id] || !at || at > now + 5000) continue
        since[t.id] = at
        changed = true
      }
      if (changed) root._upSince = since
    }
  }

  Process {
    id: publicIpProcess
    // One HTTPS GET to a fixed endpoint, size- and time-capped. Runs when the
    // panel opens (at most once a minute) and when a tunnel goes up or down;
    // turn "Look up public IP automatically" off to only run it on demand.
    command: ["curl", "-fsS", "--max-time", "6", "--max-filesize", "4096", "-H", "Accept: application/json", "https://ipinfo.io/json"]
    stdout: StdioCollector { id: ipOut; waitForEnd: true }
    onExited: function(exitCode) {
      root.publicIpBusy = false
      root._publicIpAt = Date.now()
      var info = exitCode === 0 ? Model.parseIpInfo(String(ipOut.text || "")) : null
      root.publicIpFailed = info === null
      if (info) root.publicIp = info
    }
  }
}
