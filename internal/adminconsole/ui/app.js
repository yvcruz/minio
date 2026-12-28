(() => {
  const state = {
    user: null,
    csrfToken: "",
    currentBucket: "",
    currentPrefix: "",
    plainRules: [],
    selectedMinIOUser: ""
  };

  const roleRank = { "standard-user": 1, "admin": 2, "sudo": 3 };
  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    setTimeout(() => el.classList.add("hidden"), 3200);
  }

  async function api(url, opts = {}) {
    const headers = new Headers(opts.headers || {});
    if (opts.method && opts.method !== "GET" && state.csrfToken) {
      headers.set("X-CSRF-Token", state.csrfToken);
    }
    if (opts.json !== undefined) {
      headers.set("Content-Type", "application/json");
      opts.body = JSON.stringify(opts.json);
    }
    const res = await fetch(url, { ...opts, headers, credentials: "same-origin" });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function applyRoleVisibility() {
    const r = state.user ? roleRank[state.user.role] || 0 : 0;
    document.querySelectorAll(".role-admin").forEach((el) => {
      el.classList.toggle("hidden", r < roleRank.admin);
    });
    document.querySelectorAll(".role-sudo").forEach((el) => {
      el.classList.toggle("hidden", r < roleRank.sudo);
    });
  }

  function setLoggedIn(user, csrf) {
    state.user = user;
    state.csrfToken = csrf;
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    $("current-user-info").innerHTML =
      `<strong>${escapeHTML(user.username)}</strong> <span class="badge ${escapeHTML(user.role)}">${escapeHTML(user.role)}</span>`;
    applyRoleVisibility();
    switchTab("overview");
  }

  function setLoggedOut() {
    state.user = null;
    state.csrfToken = "";
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function escapeHTML(str) {
    return String(str ?? "").replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
    }[m]));
  }

  function switchTab(tab) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `tab-${tab}`);
    });
    const titles = {
      "overview": "Cluster Overview",
      "buckets": "Buckets & Files",
      "iam-users": "MinIO Users & Access Keys",
      "policies": "Granular Policies (Plain & JSON)",
      "rwrules": "Custom Seamless R/W Rules",
      "monitoring": "Monitoring, Sessions & Logs",
      "console-users": "Console Users & Roles (SUDO)",
      "account": "My Account"
    };
    $("page-title").textContent = titles[tab] || tab;

    if (tab === "overview") loadOverview();
    if (tab === "buckets") loadBuckets();
    if (tab === "iam-users") loadMinIOUsers();
    if (tab === "policies") loadPolicies();
    if (tab === "rwrules") loadRWRules();
    if (tab === "monitoring") loadMonitoring();
    if (tab === "console-users") loadConsoleUsers();
  }

  function formatBytes(n) {
    const num = Number(n || 0);
    if (num < 1024) return `${num} B`;
    const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
    let val = num / 1024;
    let idx = 0;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return `${val.toFixed(2)} ${units[idx]}`;
  }

  async function loadOverview() {
    try {
      const info = await api("/api/v1/cluster/info");
      $("fork-version-badge").textContent = `v${info.forkVersion || ""}`;
      const renderCards = (det) => {
        const cards = [
          ["Fork Version", info.forkVersion],
          ["Release Tag", info.releaseTag],
          ["Buckets", info.bucketCount],
          ["Storage Layer", info.objectLayerOk ? "Online" : "Initializing"],
          ["Capacity Used", det ? `${formatBytes(det.usedCapacity)} / ${formatBytes(det.totalCapacity)}` : "Loading..."],
          ["Drives", det ? `${det.onlineDrives} online / ${det.offlineDrives} offline` : "Loading..."],
          ["Objects / Versions", det ? `${det.objectsCount} / ${det.versionsCount}` : "Loading..."],
          ["Commit ID", (info.commitId || "").slice(0, 12)]
        ];
        $("cluster-cards").innerHTML = cards.map(([k, v]) =>
          `<div class="stat-card"><div class="stat-label">${escapeHTML(k)}</div><div class="stat-value">${escapeHTML(v)}</div></div>`
        ).join("");
      };
      renderCards(null);

      api("/api/v1/cluster/details").then((det) => {
        renderCards(det);
        $("nodes-tbody").innerHTML = (det.nodes || []).map((n) => `
          <tr>
            <td><strong>${escapeHTML(n.endpoint)}</strong></td>
            <td><span class="badge ${n.state === "online" ? "standard-user" : "sudo"}">${escapeHTML(n.state)}</span></td>
            <td class="small">${escapeHTML(n.version || "-")}</td>
            <td>${n.drivesOk}/${n.drivesTotal} OK</td>
            <td class="small">${(n.drives || []).map((d) =>
              `${escapeHTML(d.path)} (${escapeHTML(d.state)}, ${formatBytes(d.usedSpace)}/${formatBytes(d.totalSpace)})`
            ).join("<br>")}</td>
          </tr>
        `).join("");
      }).catch((e) => showToast(e.message));
    } catch (e) { showToast(e.message); }
  }

  async function loadBuckets() {
    state.currentBucket = "";
    state.currentPrefix = "";
    $("bucket-breadcrumb").textContent = "Buckets";
    $("buckets-list-card").classList.remove("hidden");
    $("objects-card").classList.add("hidden");
    try {
      const data = await api("/api/v1/buckets");
      const isAdmin = roleRank[state.user.role] >= roleRank.admin;
      $("buckets-tbody").innerHTML = (data.buckets || []).map((b) => `
        <tr>
          <td><button class="btn ghost small-btn open-bucket" data-bucket="${escapeHTML(b.name)}">${escapeHTML(b.name)}</button></td>
          <td>${escapeHTML(b.objectsCount ?? 0)}</td>
          <td>${formatBytes(b.size ?? 0)}</td>
          <td>${escapeHTML(b.versioning || "Off")}</td>
          <td><span class="badge ${b.hasPolicy ? "admin" : ""}">${b.hasPolicy ? "Active Policy" : "None"}</span></td>
          <td class="muted small">${escapeHTML(new Date(b.created).toLocaleString())}</td>
          <td class="actions">
            <button class="btn small-btn open-bucket" data-bucket="${escapeHTML(b.name)}">Explore</button>
            <button class="btn small-btn open-bpol" data-bucket="${escapeHTML(b.name)}">Policy</button>
            ${isAdmin ? `<button class="btn danger small-btn del-bucket" data-bucket="${escapeHTML(b.name)}">Delete</button>` : ""}
          </td>
        </tr>
      `).join("");
      document.querySelectorAll(".open-bucket").forEach((el) => el.onclick = () => { switchBucketSubTab("files"); openBucket(el.dataset.bucket, ""); });
      document.querySelectorAll(".open-bpol").forEach((el) => el.onclick = () => { switchBucketSubTab("bpolicy"); openBucket(el.dataset.bucket, ""); });
      document.querySelectorAll(".del-bucket").forEach((el) => el.onclick = () => deleteBucket(el.dataset.bucket));
    } catch (e) { showToast(e.message); }
  }

  function switchBucketSubTab(btab) {
    document.querySelectorAll(".bsub-tab").forEach((b) => b.classList.toggle("active", b.dataset.btab === btab));
    ["files", "bpolicy", "brules"].forEach((t) => {
      $(`btab-${t}`).classList.toggle("hidden", t !== btab);
    });
  }

  async function loadBucketInspector(bucket) {
    try {
      const det = await api(`/api/v1/buckets/${encodeURIComponent(bucket)}/details`);
      const badges = [
        `Size: ${formatBytes(det.size)}`,
        `Objects: ${det.objectsCount}`,
        `Versioning: ${det.versioning}`,
        det.objectLock ? "ObjectLock: On" : "ObjectLock: Off",
        det.quotaBytes ? `Quota: ${formatBytes(det.quotaBytes)}` : "Quota: Unlimited"
      ];
      $("bucket-meta-badges").innerHTML = badges.map((b) => `<span class="badge">${escapeHTML(b)}</span>`).join("");
      $("bpol-json").value = det.policyJson || "";
      const bpolLines = (det.plainRules || []).map((r) => `<li><span class="badge ${r.effect === "Deny" ? "sudo" : "standard-user"}">${escapeHTML(r.effect)}</span> ${escapeHTML(r.summary)}</li>`);
      $("bucket-plain-summary").innerHTML = bpolLines.length
        ? `<ul class="plain-list">${bpolLines.join("")}</ul>`
        : `<span class="muted">No bucket policy statements defined on this bucket.</span>`;
      const rwLines = (det.matchingRwRules || []).map((s) => `<li>${escapeHTML(s)}</li>`);
      $("bucket-rw-summary").innerHTML = rwLines.length
        ? `<ul class="plain-list">${rwLines.join("")}</ul>`
        : `<span class="muted">No custom R/W rules matching this bucket yet.</span>`;
    } catch (e) { showToast(e.message); }
  }

  async function openBucket(bucket, prefix) {
    state.currentBucket = bucket;
    state.currentPrefix = prefix;
    $("bucket-breadcrumb").textContent = `Buckets / ${bucket}${prefix ? " / " + prefix : ""}`;
    $("buckets-list-card").classList.add("hidden");
    $("objects-card").classList.remove("hidden");
    loadBucketInspector(bucket);
    try {
      const data = await api(`/api/v1/buckets/${encodeURIComponent(bucket)}/objects?prefix=${encodeURIComponent(prefix)}`);
      $("objects-tbody").innerHTML = (data.entries || []).map((e) => `
        <tr>
          <td>${e.isDir
            ? `<button class="btn ghost small-btn open-dir" data-key="${escapeHTML(e.key)}">📁 ${escapeHTML(e.name)}</button>`
            : `📄 ${escapeHTML(e.name)}`}</td>
          <td>${e.isDir ? "Folder" : "File"}</td>
          <td>${e.isDir ? "-" : e.size}</td>
          <td class="muted small">${e.isDir ? "-" : escapeHTML(new Date(e.lastModified).toLocaleString())}</td>
          <td>
            ${!e.isDir ? `<a class="btn small-btn" href="/api/v1/buckets/${encodeURIComponent(bucket)}/download?key=${encodeURIComponent(e.key)}">Download</a>` : ""}
            <button class="btn danger small-btn del-obj" data-key="${escapeHTML(e.key)}">Delete</button>
          </td>
        </tr>
      `).join("");
      document.querySelectorAll(".open-dir").forEach((el) => el.onclick = () => openBucket(bucket, el.dataset.key));
      document.querySelectorAll(".del-obj").forEach((el) => el.onclick = () => deleteObject(bucket, el.dataset.key));
    } catch (e) { showToast(e.message); }
  }

  async function deleteBucket(name) {
    if (!confirm(`Delete bucket ${name}?`)) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(name)}`, { method: "DELETE" });
      showToast(`Deleted bucket ${name}`);
      loadBuckets();
    } catch (e) { showToast(e.message); }
  }

  async function deleteObject(bucket, key) {
    if (!confirm(`Delete ${key}?`)) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(bucket)}/objects?key=${encodeURIComponent(key)}`, { method: "DELETE" });
      showToast(`Deleted ${key}`);
      openBucket(bucket, state.currentPrefix);
    } catch (e) { showToast(e.message); }
  }

  async function loadMinIOUsers() {
    try {
      const [usersData, keysData] = await Promise.all([
        api("/api/v1/iam/users"),
        api("/api/v1/iam/keys")
      ]);
      state.rootAccessKey = keysData.rootAccessKey || "";
      $("root-ak-badge").textContent = `Root Key: ${state.rootAccessKey || "-"}`;
      $("all-keys-tbody").innerHTML = (keysData.serviceAccounts || []).map((c) => `
        <tr>
          <td><strong>${escapeHTML(c.accessKey)}</strong></td>
          <td>${escapeHTML(c.parentUser || state.rootAccessKey || "-")}</td>
          <td>${escapeHTML(c.name || "-")}</td>
          <td>${escapeHTML(c.accountType || "service-account")}</td>
          <td><button class="btn danger small-btn global-svc-del" data-ak="${escapeHTML(c.accessKey)}">Revoke</button></td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">No service account keys found (only Root key active).</td></tr>`;
      document.querySelectorAll(".global-svc-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Revoke key ${b.dataset.ak}?`)) return;
        await api(`/api/v1/iam/credentials/${encodeURIComponent(b.dataset.ak)}`, { method: "DELETE" });
        loadMinIOUsers();
      });

      const data = usersData;
      $("iam-users-tbody").innerHTML = (data.users || []).map((u) => `
        <tr>
          <td><strong>${escapeHTML(u.accessKey)}</strong></td>
          <td>${escapeHTML(u.status)}</td>
          <td>${escapeHTML(u.policyName || "-")}</td>
          <td class="actions">
            <button class="btn small-btn iam-keys" data-ak="${escapeHTML(u.accessKey)}">Access Keys</button>
            <button class="btn small-btn iam-toggle" data-ak="${escapeHTML(u.accessKey)}" data-enabled="${u.status !== "enabled"}">
              ${u.status === "enabled" ? "Disable" : "Enable"}
            </button>
            <button class="btn danger small-btn iam-del" data-ak="${escapeHTML(u.accessKey)}">Delete</button>
          </td>
        </tr>
      `).join("");
      document.querySelectorAll(".iam-keys").forEach((b) => b.onclick = () => loadServiceAccounts(b.dataset.ak));
      document.querySelectorAll(".iam-toggle").forEach((b) => b.onclick = async () => {
        await api(`/api/v1/iam/users/${encodeURIComponent(b.dataset.ak)}/status`, {
          method: "PUT", json: { enabled: b.dataset.enabled === "true" }
        });
        loadMinIOUsers();
      });
      document.querySelectorAll(".iam-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Delete MinIO user ${b.dataset.ak}?`)) return;
        await api(`/api/v1/iam/users/${encodeURIComponent(b.dataset.ak)}`, { method: "DELETE" });
        loadMinIOUsers();
      });
    } catch (e) { showToast(e.message); }
  }

  async function loadServiceAccounts(ak) {
    state.selectedMinIOUser = ak;
    $("svc-acc-card").classList.remove("hidden");
    $("svc-acc-title").textContent = `Access Keys for ${ak}`;
    $("svc-secret-banner").classList.add("hidden");
    const data = await api(`/api/v1/iam/users/${encodeURIComponent(ak)}/credentials`);
    $("svc-acc-tbody").innerHTML = (data.credentials || []).map((c) => `
      <tr>
        <td>${escapeHTML(c.accessKey)}</td>
        <td>${escapeHTML(c.name || "-")}</td>
        <td>${escapeHTML(c.accountType || "service-account")}</td>
        <td><button class="btn danger small-btn svc-del" data-ak="${escapeHTML(c.accessKey)}">Revoke</button></td>
      </tr>
    `).join("");
    document.querySelectorAll(".svc-del").forEach((b) => b.onclick = async () => {
      await api(`/api/v1/iam/credentials/${encodeURIComponent(b.dataset.ak)}`, { method: "DELETE" });
      loadServiceAccounts(ak);
    });
  }

  async function populateBucketAndUserSelects() {
    const [bData, uData] = await Promise.all([
      api("/api/v1/buckets").catch(() => ({ buckets: [] })),
      api("/api/v1/iam/users").catch(() => ({ users: [] }))
    ]);
    const buckets = bData.buckets || [];
    const users = uData.users || [];

    const bucketOpts = `<option value="*">All Buckets (*)</option>` +
      buckets.map((b) => `<option value="${escapeHTML(b.name)}">${escapeHTML(b.name)}</option>`).join("");
    if ($("rule-bucket")) $("rule-bucket").innerHTML = bucketOpts;
    if ($("rw-bucket")) $("rw-bucket").innerHTML = bucketOpts;

    if ($("attach-ak")) {
      $("attach-ak").innerHTML = users.map((u) => `<option value="${escapeHTML(u.accessKey)}">${escapeHTML(u.accessKey)}</option>`).join("");
    }
    if ($("rw-principal-select")) {
      $("rw-principal-select").innerHTML =
        `<option value="*">All Users (*)</option><option value="anonymous">Anonymous Only</option>` +
        users.map((u) => `<option value="${escapeHTML(u.accessKey)}">${escapeHTML(u.accessKey)}</option>`).join("");
    }
  }

  async function loadPolicies() {
    try {
      await populateBucketAndUserSelects();
      const data = await api("/api/v1/iam/policies");
      const policies = data.policies || [];
      if ($("attach-policy")) {
        $("attach-policy").innerHTML = policies.map((p) => `<option value="${escapeHTML(p.name)}">${escapeHTML(p.name)}</option>`).join("");
      }
      $("policies-tbody").innerHTML = policies.map((p) => `
        <tr>
          <td><strong>${escapeHTML(p.name)}</strong></td>
          <td class="small">${(p.plainRules || []).map((r) =>
            `<span class="badge ${r.effect === "Deny" ? "sudo" : "standard-user"}">${escapeHTML(r.effect || "Allow")}</span> ${escapeHTML(r.summary)}`
          ).join("<br>")}</td>
          <td class="actions">
            <button class="btn small-btn pol-edit" data-name="${escapeHTML(p.name)}">Edit</button>
            <button class="btn danger small-btn pol-del" data-name="${escapeHTML(p.name)}">Delete</button>
          </td>
        </tr>
      `).join("");
      const byName = new Map(policies.map((p) => [p.name, p]));
      document.querySelectorAll(".pol-edit").forEach((b) => b.onclick = () => {
        const p = byName.get(b.dataset.name);
        $("pol-name").value = p.name;
        $("pol-json").value = p.policyJson;
        state.plainRules = p.plainRules || [];
        renderPlainRules();
      });
      document.querySelectorAll(".pol-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Delete policy ${b.dataset.name}?`)) return;
        await api(`/api/v1/iam/policies/${encodeURIComponent(b.dataset.name)}`, { method: "DELETE" });
        loadPolicies();
      });
    } catch (e) { showToast(e.message); }
  }

  function renderPlainRules() {
    $("plain-rules-list").innerHTML = state.plainRules.map((r, i) =>
      `<li>${escapeHTML(r.summary || `${r.effect} ${r.accessLevel} on ${r.bucket}/${r.prefix}`)} <button class="btn ghost small-btn rm-rule" data-idx="${i}">&times;</button></li>`
    ).join("");
    document.querySelectorAll(".rm-rule").forEach((b) => b.onclick = async () => {
      state.plainRules.splice(Number(b.dataset.idx), 1);
      await syncPlainToJSON();
    });
  }

  async function syncPlainToJSON() {
    if (state.plainRules.length === 0) {
      renderPlainRules();
      return;
    }
    const res = await api("/api/v1/iam/policies/explain", { method: "POST", json: { plainRules: state.plainRules } });
    $("pol-json").value = res.policyJson;
    state.plainRules = res.plainRules || [];
    renderPlainRules();
  }

  function updateRWPreview() {
    const effect = ($("rw-effect").value || "deny").toUpperCase();
    const ops = $("rw-op").value;
    const bucket = $("rw-bucket").value || "*";
    const prefix = $("rw-prefix").value ? `/${$("rw-prefix").value}` : "";
    const principal = $("rw-principal-select").value || "*";
    const cidr = $("rw-cidrs").value ? ` from IP [${$("rw-cidrs").value}]` : "";
    const owner = $("rw-owner").checked ? " (including Root/Owner)" : "";
    $("rw-live-preview").innerHTML = `<strong>Rule Preview:</strong> <span class="badge ${effect === "DENY" ? "sudo" : "standard-user"}">${escapeHTML(effect)}</span> [${escapeHTML(ops)}] on <strong>${escapeHTML(bucket + prefix)}</strong> for <strong>${escapeHTML(principal)}</strong>${escapeHTML(cidr)}${escapeHTML(owner)}`;
  }

  async function loadRWRules() {
    try {
      await populateBucketAndUserSelects();
      updateRWPreview();
      const data = await api("/api/v1/rwrules");
      const rules = data.rules || [];
      $("rw-tbody").innerHTML = rules.map((r) => `
        <tr>
          <td><strong>${escapeHTML(r.name)}</strong></td>
          <td class="small"><span class="badge ${r.effect === "deny" ? "sudo" : "standard-user"}">${escapeHTML((r.effect || "deny").toUpperCase())}</span> ${escapeHTML(r.plainSummary)}</td>
          <td>${r.enabled ? "Active" : "Disabled"}</td>
          <td class="actions">
            <button class="btn small-btn rw-toggle" data-id="${escapeHTML(r.id)}">${r.enabled ? "Disable" : "Enable"}</button>
            <button class="btn danger small-btn rw-del" data-id="${escapeHTML(r.id)}">Delete</button>
          </td>
        </tr>
      `).join("") || `<tr><td colspan="4" class="muted">No custom R/W rules configured yet.</td></tr>`;
      const byId = new Map(rules.map((r) => [r.id, r]));
      document.querySelectorAll(".rw-toggle").forEach((b) => b.onclick = async () => {
        const rule = byId.get(b.dataset.id);
        if (!rule) return;
        rule.enabled = !rule.enabled;
        await api("/api/v1/rwrules", { method: "POST", json: rule });
        loadRWRules();
      });
      document.querySelectorAll(".rw-del").forEach((b) => b.onclick = async () => {
        if (!confirm("Delete R/W rule?")) return;
        await api(`/api/v1/rwrules/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
        loadRWRules();
      });
    } catch (e) { showToast(e.message); }
  }

  async function loadMonitoring() {
    try {
      const mon = await api("/api/v1/monitoring");
      $("mon-nodes-tbody").innerHTML = (mon.nodes || []).map((n) => `
        <tr>
          <td><strong>${escapeHTML(n.endpoint)}</strong></td>
          <td>${n.isLeader ? "Leader" : "Peer"}</td>
          <td>${escapeHTML(n.numCpu || "-")}</td>
          <td>${formatBytes(n.memAlloc || 0)}</td>
          <td>${escapeHTML(n.uptime || 0)}s</td>
          <td class="small">${Object.entries(n.network || {}).map(([k, v]) => `${escapeHTML(k)}: ${escapeHTML(v)}`).join(", ") || "-"}</td>
        </tr>
      `).join("");
      $("mon-activity-tbody").innerHTML = (mon.consoleActivity || []).map((a) => `
        <tr>
          <td class="small">${escapeHTML(new Date(a.time).toLocaleString())}</td>
          <td>${escapeHTML(a.username)}</td>
          <td><span class="badge ${escapeHTML(a.role)}">${escapeHTML(a.role)}</span></td>
          <td class="small">${escapeHTML(a.sourceIp)}</td>
          <td class="small">${escapeHTML(a.action)}${a.detail ? " — " + escapeHTML(a.detail) : ""}</td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">No console activity recorded yet.</td></tr>`;
      $("mon-logs-tbody").innerHTML = (mon.serverLogs || []).map((l) => `
        <tr>
          <td class="small">${escapeHTML(l.time || "")}</td>
          <td>${escapeHTML(l.level || "")}</td>
          <td class="small">${escapeHTML(l.message || "")}</td>
        </tr>
      `).join("") || `<tr><td colspan="3" class="muted">No buffered server logs available.</td></tr>`;
    } catch (e) { showToast(e.message); }
  }

  async function loadConsoleUsers() {
    try {
      const data = await api("/api/v1/console/users");
      $("cu-tbody").innerHTML = (data.users || []).map((u) => `
        <tr>
          <td><strong>${escapeHTML(u.username)}</strong></td>
          <td><span class="badge ${escapeHTML(u.role)}">${escapeHTML(u.role)}</span></td>
          <td>${u.enabled ? "Active" : "Disabled"}</td>
          <td class="small">${escapeHTML((u.allowedBuckets || []).join(", ") || "All")}</td>
          <td class="actions">
            <button class="btn small-btn cu-toggle" data-u="${escapeHTML(u.username)}" data-en="${!u.enabled}">
              ${u.enabled ? "Disable" : "Enable"}
            </button>
            <button class="btn danger small-btn cu-del" data-u="${escapeHTML(u.username)}">Delete</button>
          </td>
        </tr>
      `).join("");
      document.querySelectorAll(".cu-toggle").forEach((b) => b.onclick = async () => {
        try {
          await api(`/api/v1/console/users/${encodeURIComponent(b.dataset.u)}`, {
            method: "PUT", json: { enabled: b.dataset.en === "true" }
          });
          loadConsoleUsers();
        } catch (e) { showToast(e.message); }
      });
      document.querySelectorAll(".cu-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Delete console user ${b.dataset.u}?`)) return;
        try {
          await api(`/api/v1/console/users/${encodeURIComponent(b.dataset.u)}`, { method: "DELETE" });
          loadConsoleUsers();
        } catch (e) { showToast(e.message); }
      });
    } catch (e) { showToast(e.message); }
  }

  // Event bindings
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => switchTab(btn.dataset.tab);
  });

  $("login-form").onsubmit = async (ev) => {
    ev.preventDefault();
    $("login-error").classList.add("hidden");
    try {
      const res = await api("/api/v1/auth/login", {
        method: "POST",
        json: { username: $("login-user").value, password: $("login-pass").value }
      });
      setLoggedIn(res.user, res.csrfToken);
    } catch (e) {
      $("login-error").textContent = e.message;
      $("login-error").classList.remove("hidden");
    }
  };

  $("logout-btn").onclick = async () => {
    await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
    setLoggedOut();
  };

  document.querySelectorAll(".bsub-tab").forEach((b) => {
    b.onclick = () => switchBucketSubTab(b.dataset.btab);
  });

  $("goto-rwrules-btn").onclick = () => switchTab("rwrules");

  $("bp-add-stmt-btn").onclick = () => {
    let doc = { Version: "2012-10-17", Statement: [] };
    const raw = $("bpol-json").value.trim();
    if (raw) {
      try { doc = JSON.parse(raw); } catch (e) { showToast("Invalid existing JSON"); return; }
      if (!Array.isArray(doc.Statement)) doc.Statement = [];
    }
    const level = $("bp-level").value;
    const actionsMap = {
      read: ["s3:GetObject"],
      write: ["s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      readwrite: ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
      all: ["s3:*"]
    };
    let pfx = ($("bp-prefix").value || "*").replace(/^\/+/, "");
    const res = pfx === "*" || pfx === ""
      ? [`arn:aws:s3:::${state.currentBucket}`, `arn:aws:s3:::${state.currentBucket}/*`]
      : [`arn:aws:s3:::${state.currentBucket}/${pfx}`];
    const stmt = {
      Sid: `Rule_${Date.now()}`,
      Effect: $("bp-effect").value,
      Principal: { AWS: ["*"] },
      Action: actionsMap[level] || ["s3:GetObject"],
      Resource: res
    };
    const cidr = $("bp-cidr").value.trim();
    if (cidr) {
      stmt.Condition = { IpAddress: { "aws:SourceIp": [cidr] } };
    }
    doc.Statement.push(stmt);
    $("bpol-json").value = JSON.stringify(doc, null, 2);
    showToast("Statement added to JSON (click Save Bucket Policy to apply)");
  };

  $("save-bpol-btn").onclick = async () => {
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/policy`, {
        method: "PUT", json: { policyJson: $("bpol-json").value }
      });
      showToast("Bucket policy saved");
      loadBucketInspector(state.currentBucket);
    } catch (e) { showToast(e.message); }
  };

  $("del-bpol-btn").onclick = async () => {
    if (!confirm(`Delete bucket policy for ${state.currentBucket}?`)) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/policy`, { method: "DELETE" });
      showToast("Bucket policy deleted");
      loadBucketInspector(state.currentBucket);
    } catch (e) { showToast(e.message); }
  };

  $("protect-folder-btn").onclick = async () => {
    const pfx = state.currentPrefix ? `${state.currentPrefix}*` : "*";
    switchTab("rwrules");
    await populateBucketAndUserSelects();
    $("rw-name").value = `Protect ${state.currentBucket}/${pfx}`;
    $("rw-effect").value = "deny";
    $("rw-op").value = "write,delete";
    $("rw-bucket").value = state.currentBucket;
    $("rw-prefix").value = pfx;
    $("rw-principal-select").value = "*";
    $("rw-owner").checked = true;
    updateRWPreview();
  };

  $("create-bucket-btn").onclick = async () => {
    try {
      await api("/api/v1/buckets", { method: "POST", json: { name: $("new-bucket-name").value } });
      $("new-bucket-name").value = "";
      loadBuckets();
    } catch (e) { showToast(e.message); }
  };

  $("obj-back-btn").onclick = () => {
    if (!state.currentPrefix) {
      loadBuckets();
      return;
    }
    const parts = state.currentPrefix.replace(/\/$/, "").split("/");
    parts.pop();
    openBucket(state.currentBucket, parts.length ? parts.join("/") + "/" : "");
  };

  $("create-folder-btn").onclick = async () => {
    const name = $("new-folder-name").value.trim().replace(/^\/+|\/+$/g, "");
    if (!name) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/folder`, {
        method: "POST", json: { prefix: state.currentPrefix + name + "/" }
      });
      $("new-folder-name").value = "";
      openBucket(state.currentBucket, state.currentPrefix);
    } catch (e) { showToast(e.message); }
  };

  $("upload-file-btn").onclick = async () => {
    const file = $("upload-file-input").files[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("prefix", state.currentPrefix);
    fd.append("file", file);
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/upload`, { method: "POST", body: fd });
      $("upload-file-input").value = "";
      showToast(`Uploaded ${file.name}`);
      openBucket(state.currentBucket, state.currentPrefix);
    } catch (e) { showToast(e.message); }
  };

  $("iam-create-btn").onclick = async () => {
    try {
      await api("/api/v1/iam/users", {
        method: "POST",
        json: { accessKey: $("iam-new-ak").value, secretKey: $("iam-new-sk").value }
      });
      $("iam-new-ak").value = "";
      $("iam-new-sk").value = "";
      loadMinIOUsers();
    } catch (e) { showToast(e.message); }
  };

  $("svc-create-btn").onclick = async () => {
    try {
      const cred = await api(`/api/v1/iam/users/${encodeURIComponent(state.selectedMinIOUser)}/credentials`, {
        method: "POST", json: { name: $("svc-name").value }
      });
      $("svc-secret-banner").textContent = `New Credential — AccessKey: ${cred.accessKey} | SecretKey: ${cred.secretKey} (save now, shown once)`;
      $("svc-secret-banner").classList.remove("hidden");
      loadServiceAccounts(state.selectedMinIOUser);
    } catch (e) { showToast(e.message); }
  };

  $("add-plain-rule-btn").onclick = async () => {
    state.plainRules.push({
      effect: $("rule-effect").value,
      accessLevel: $("rule-level").value,
      bucket: $("rule-bucket").value || "*",
      prefix: $("rule-prefix").value || ""
    });
    try { await syncPlainToJSON(); } catch (e) { showToast(e.message); }
  };

  $("explain-json-btn").onclick = async () => {
    try {
      const res = await api("/api/v1/iam/policies/explain", { method: "POST", json: { policyJson: $("pol-json").value } });
      state.plainRules = res.plainRules || [];
      renderPlainRules();
    } catch (e) { showToast(e.message); }
  };

  $("save-policy-btn").onclick = async () => {
    try {
      await api("/api/v1/iam/policies", {
        method: "POST", json: { name: $("pol-name").value, policyJson: $("pol-json").value }
      });
      showToast("Policy saved");
      loadPolicies();
    } catch (e) { showToast(e.message); }
  };

  $("attach-btn").onclick = async () => {
    try {
      await api("/api/v1/iam/policies/attach", {
        method: "POST", json: { accessKey: $("attach-ak").value, policyName: $("attach-policy").value }
      });
      showToast("Policy attached");
    } catch (e) { showToast(e.message); }
  };

  $("refresh-mon-btn").onclick = () => loadMonitoring();
  $("root-svc-create-btn").onclick = () => {
    if (state.rootAccessKey) loadServiceAccounts(state.rootAccessKey);
  };

  $("clear-plain-rules-btn").onclick = () => {
    state.plainRules = [];
    $("pol-json").value = "";
    renderPlainRules();
  };

  ["rw-effect", "rw-op", "rw-bucket", "rw-prefix", "rw-principal-select", "rw-cidrs", "rw-owner"].forEach((id) => {
    if ($(id)) $(id).addEventListener("input", updateRWPreview);
    if ($(id)) $(id).addEventListener("change", updateRWPreview);
  });

  $("tpl-protect-folder").onclick = () => {
    $("rw-name").value = "Protect folder from writes";
    $("rw-effect").value = "deny";
    $("rw-op").value = "write,delete";
    $("rw-prefix").value = "dd/*";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "";
    $("rw-owner").checked = true;
    updateRWPreview();
  };
  $("tpl-block-ip").onclick = () => {
    $("rw-name").value = "Block CIDR on bucket";
    $("rw-effect").value = "deny";
    $("rw-op").value = "read,write,delete,list";
    $("rw-prefix").value = "*";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "10.171.20.0/24";
    $("rw-owner").checked = false;
    updateRWPreview();
  };
  $("tpl-allow-read").onclick = () => {
    $("rw-name").value = "Allow read-only on prefix";
    $("rw-effect").value = "allow";
    $("rw-op").value = "read";
    $("rw-prefix").value = "public/*";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "";
    $("rw-owner").checked = false;
    updateRWPreview();
  };

  $("rw-save-btn").onclick = async () => {
    const ops = $("rw-op").value.split(",").filter(Boolean);
    const principal = $("rw-principal-select").value || "*";
    const cidrs = $("rw-cidrs").value.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await api("/api/v1/rwrules", {
        method: "POST",
        json: {
          name: $("rw-name").value,
          enabled: true,
          effect: $("rw-effect").value,
          operations: ops,
          bucket: $("rw-bucket").value || "*",
          prefix: $("rw-prefix").value || "",
          principals: [principal],
          sourceCidrs: cidrs,
          enforceOnOwner: $("rw-owner").checked
        }
      });
      $("rw-name").value = "";
      showToast("Custom R/W rule saved");
      loadRWRules();
    } catch (e) { showToast(e.message); }
  };

  $("cu-create-btn").onclick = async () => {
    const buckets = $("cu-buckets").value.split(",").map((s) => s.trim()).filter(Boolean);
    try {
      await api("/api/v1/console/users", {
        method: "POST",
        json: {
          username: $("cu-user").value,
          password: $("cu-pass").value,
          role: $("cu-role").value,
          allowedBuckets: buckets
        }
      });
      $("cu-user").value = "";
      $("cu-pass").value = "";
      loadConsoleUsers();
    } catch (e) { showToast(e.message); }
  };

  $("own-pass-form").onsubmit = async (ev) => {
    ev.preventDefault();
    try {
      await api("/api/v1/auth/password", {
        method: "POST",
        json: { currentPassword: $("own-curr-pass").value, newPassword: $("own-new-pass").value }
      });
      $("own-curr-pass").value = "";
      $("own-new-pass").value = "";
      showToast("Password updated");
    } catch (e) { showToast(e.message); }
  };

  // Boot session check
  api("/api/v1/auth/me")
    .then((res) => setLoggedIn(res.user, res.csrfToken))
    .catch(() => setLoggedOut());
})();
