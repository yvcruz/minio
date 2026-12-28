(() => {
  const state = {
    user: null,
    csrfToken: "",
    sessionExpires: "",
    tlsActive: false,
    recentActivity: [],
    currentBucket: "",
    currentPrefix: "",
    allBuckets: [],
    allEntries: [],
    plainRules: [],
    editingStmtIdx: -1,
    selectedMinIOUser: "",
    rootAccessKey: ""
  };

  const roleRank = { "standard-user": 1, "admin": 2, "sudo": 3 };
  const $ = (id) => document.getElementById(id);
  const t = (k) => (window.consoleI18n ? window.consoleI18n.t(k) : k);

  function showToast(msg, kind = "info") {
    const el = $("toast");
    el.textContent = msg;
    el.className = `toast ${kind === "error" ? "error" : kind === "success" ? "success" : ""}`;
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

  function escapeHTML(str) {
    return String(str ?? "").replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
    }[m]));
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

  function applyRoleVisibility() {
    const r = state.user ? roleRank[state.user.role] || 0 : 0;
    document.querySelectorAll(".role-admin").forEach((el) => {
      el.classList.toggle("hidden", r < roleRank.admin);
    });
    document.querySelectorAll(".role-sudo").forEach((el) => {
      el.classList.toggle("hidden", r < roleRank.sudo);
    });
  }

  function setLoggedIn(res) {
    state.user = res.user;
    state.csrfToken = res.csrfToken;
    state.sessionExpires = res.sessionExpires || "";
    state.tlsActive = !!res.tlsActive;
    state.recentActivity = res.recentActivity || [];

    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    const initials = (res.user.username || "U").slice(0, 2).toUpperCase();
    $("current-user-info").innerHTML = `
      <div class="avatar">${escapeHTML(initials)}</div>
      <div style="min-width:0;">
        <div style="font-weight:600;overflow:hidden;text-overflow:ellipsis;">${escapeHTML(res.user.username)}</div>
        <span class="badge ${escapeHTML(res.user.role)}">${escapeHTML(res.user.role)}</span>
      </div>
    `;
    applyRoleVisibility();
    switchTab("overview");
  }

  function setLoggedOut() {
    state.user = null;
    state.csrfToken = "";
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
  }

  function switchTab(tab) {
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("hidden", p.id !== `tab-${tab}`);
    });
    const meta = {
      "overview": [t("title_overview"), t("sub_overview")],
      "buckets": [t("title_buckets"), t("sub_buckets")],
      "iam-users": [t("title_iam_users"), t("sub_iam_users")],
      "policies": [t("title_policies"), t("sub_policies")],
      "rwrules": [t("title_rwrules"), t("sub_rwrules")],
      "monitoring": [t("title_monitoring"), t("sub_monitoring")],
      "console-users": [t("title_console_users"), t("sub_console_users")],
      "account": [t("title_account"), t("sub_account")]
    }[tab] || [tab, ""];
    $("page-title").textContent = meta[0];
    $("page-subtitle").textContent = meta[1];

    if (tab === "overview") loadOverview();
    if (tab === "buckets") loadBuckets();
    if (tab === "iam-users") loadMinIOUsers();
    if (tab === "policies") loadPolicies();
    if (tab === "rwrules") loadRWRules();
    if (tab === "monitoring") loadMonitoring();
    if (tab === "console-users") loadConsoleUsers();
    if (tab === "account") loadAccount();
  }

  async function loadOverview() {
    try {
      const info = await api("/api/v1/cluster/info");
      $("fork-version-badge").textContent = `v${info.forkVersion || ""}`;
      const renderCards = (det) => {
        const pct = det && det.totalCapacity > 0 ? Math.min(100, (det.usedCapacity / det.totalCapacity) * 100) : 0;
        const capHTML = det
          ? `${formatBytes(det.usedCapacity)} / ${formatBytes(det.totalCapacity)} (${pct.toFixed(1)}%)<div class="progress-track"><div class="progress-fill" style="width:${pct.toFixed(1)}%"></div></div>`
          : "Loading...";
        const cards = [
          ["Fork Version", escapeHTML(info.forkVersion)],
          ["Release Tag", escapeHTML(info.releaseTag)],
          ["Capacity Used", capHTML],
          ["Drives", det ? `${det.onlineDrives} online / ${det.offlineDrives} offline` : "Loading..."],
          ["Objects / Versions", det ? `${det.objectsCount} / ${det.versionsCount}` : "Loading..."],
          ["Buckets", escapeHTML(info.bucketCount)],
          ["Storage Layer", info.objectLayerOk ? "Online" : "Initializing"],
          ["Commit ID", `<code>${escapeHTML((info.commitId || "").slice(0, 12))}</code>`]
        ];
        $("cluster-cards").innerHTML = cards.map(([k, v]) =>
          `<div class="stat-card"><div class="stat-label">${escapeHTML(k)}</div><div class="stat-value">${v}</div></div>`
        ).join("");
      };
      renderCards(null);

      api("/api/v1/cluster/details").then((det) => {
        renderCards(det);
        $("topbar-health-pill").textContent = det.offlineDrives > 0 ? `${det.offlineDrives} Drive(s) Offline` : "Cluster Healthy";
        $("topbar-health-pill").className = `badge ${det.offlineDrives > 0 ? "warn" : "standard-user"}`;
        $("nodes-tbody").innerHTML = (det.nodes || []).map((n) => `
          <tr>
            <td><strong>${escapeHTML(n.endpoint)}</strong></td>
            <td><span class="badge ${n.state === "online" ? "standard-user" : "sudo"}">${escapeHTML(n.state)}</span></td>
            <td class="mono">${escapeHTML(n.version || "-")}</td>
            <td>${n.drivesOk}/${n.drivesTotal} OK</td>
            <td class="small">${(n.drives || []).map((d) => {
              const dp = d.totalSpace > 0 ? Math.min(100, (d.usedSpace / d.totalSpace) * 100) : 0;
              return `<div style="margin-bottom:6px;"><code>${escapeHTML(d.path)}</code> (${escapeHTML(d.state)}, ${formatBytes(d.usedSpace)}/${formatBytes(d.totalSpace)})<div class="progress-track"><div class="progress-fill" style="width:${dp.toFixed(1)}%"></div></div></div>`;
            }).join("")}</td>
          </tr>
        `).join("");
      }).catch((e) => showToast(e.message, "error"));
    } catch (e) { showToast(e.message, "error"); }
  }

  function renderBucketsTable() {
    const q = ($("bucket-filter-input")?.value || "").toLowerCase();
    const isAdmin = roleRank[state.user.role] >= roleRank.admin;
    const rows = state.allBuckets.filter((b) => b.name.toLowerCase().includes(q));
    $("buckets-tbody").innerHTML = rows.map((b) => `
      <tr>
        <td><button class="btn ghost small-btn open-bucket" data-bucket="${escapeHTML(b.name)}"><strong>${escapeHTML(b.name)}</strong></button></td>
        <td>${escapeHTML(b.objectsCount ?? 0)}</td>
        <td>${formatBytes(b.size ?? 0)}</td>
        <td>${escapeHTML(b.versioning || "Off")}</td>
        <td><span class="badge ${b.hasPolicy ? "admin" : ""}">${b.hasPolicy ? "Active Policy" : "None"}</span></td>
        <td class="muted small">${escapeHTML(new Date(b.created).toLocaleString())}</td>
        <td class="actions">
          <button class="btn small-btn open-bucket" data-bucket="${escapeHTML(b.name)}">Explore</button>
          <button class="btn small-btn open-bpol" data-bucket="${escapeHTML(b.name)}">Policy</button>
          <button class="btn small-btn open-brules" data-bucket="${escapeHTML(b.name)}">R/W Rules</button>
          ${isAdmin ? `<button class="btn danger small-btn del-bucket" data-bucket="${escapeHTML(b.name)}">Delete</button>` : ""}
        </td>
      </tr>
    `).join("") || `<tr><td colspan="7" class="muted">No buckets match filter.</td></tr>`;
    document.querySelectorAll(".open-bucket").forEach((el) => el.onclick = () => { switchBucketSubTab("files"); openBucket(el.dataset.bucket, ""); });
    document.querySelectorAll(".open-bpol").forEach((el) => el.onclick = () => { switchBucketSubTab("bpolicy"); openBucket(el.dataset.bucket, ""); });
    document.querySelectorAll(".open-brules").forEach((el) => el.onclick = () => { switchBucketSubTab("brules"); openBucket(el.dataset.bucket, ""); });
    document.querySelectorAll(".del-bucket").forEach((el) => el.onclick = () => deleteBucket(el.dataset.bucket));
  }

  async function loadBuckets() {
    state.currentBucket = "";
    state.currentPrefix = "";
    $("bucket-breadcrumb").textContent = "Buckets";
    $("buckets-list-card").classList.remove("hidden");
    $("objects-card").classList.add("hidden");
    try {
      const data = await api("/api/v1/buckets");
      state.allBuckets = data.buckets || [];
      renderBucketsTable();
    } catch (e) { showToast(e.message, "error"); }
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
      state.editingStmtIdx = -1;
      $("bp-form-title").textContent = "Add Bucket Policy Statement";
      $("bp-cancel-edit-btn").classList.add("hidden");
      const isAdmin = roleRank[state.user.role] >= roleRank.admin;
      const rules = det.plainRules || [];
      $("bucket-effective-summary").innerHTML = (det.policySummary || []).map((line) => `<li>${escapeHTML(line)}</li>`).join("") ||
        `<li class="muted">No policy summary available.</li>`;
      $("bucket-plain-tbody").innerHTML = rules.map((r, idx) => `
        <tr>
          <td>${idx + 1}</td>
          <td class="mono">${escapeHTML(r.sid || "-")}</td>
          <td><span class="badge ${r.effect === "Deny" ? "sudo" : "standard-user"}">${escapeHTML(r.effect)}</span></td>
          <td class="small">${escapeHTML(r.summary)}</td>
          <td class="actions">
            ${isAdmin ? `<button class="btn small-btn bp-edit-stmt" data-idx="${idx}">Edit</button>
            <button class="btn danger small-btn bp-del-stmt" data-idx="${idx}">Delete</button>` : `<span class="muted small">Read-only</span>`}
          </td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">No bucket policy statements defined on this bucket.</td></tr>`;

      document.querySelectorAll(".bp-edit-stmt").forEach((btn) => btn.onclick = () => {
        const idx = Number(btn.dataset.idx);
        const r = rules[idx];
        if (!r) return;
        state.editingStmtIdx = idx;
        $("bp-form-title").textContent = `Editing Statement #${idx + 1} (${r.sid || "no Sid"})`;
        $("bp-cancel-edit-btn").classList.remove("hidden");
        $("bp-effect").value = r.effect || "Allow";
        $("bp-level").value = r.accessLevel === "admin" ? "all" : (["read", "write", "readwrite"].includes(r.accessLevel) ? r.accessLevel : "read");
        $("bp-prefix").value = r.prefix || "*";
        let cidr = "";
        try {
          const doc = JSON.parse($("bpol-json").value);
          const st = doc.Statement[idx];
          const ips = st?.Condition?.IpAddress?.["aws:SourceIp"];
          if (Array.isArray(ips)) cidr = ips.join(", ");
        } catch (_) {}
        $("bp-cidr").value = cidr;
      });

      document.querySelectorAll(".bp-del-stmt").forEach((btn) => btn.onclick = async () => {
        const idx = Number(btn.dataset.idx);
        if (!confirm(`Delete statement #${idx + 1} from bucket ${bucket}?`)) return;
        try {
          const doc = JSON.parse($("bpol-json").value);
          doc.Statement.splice(idx, 1);
          if (doc.Statement.length === 0) {
            await api(`/api/v1/buckets/${encodeURIComponent(bucket)}/policy`, { method: "DELETE" });
          } else {
            await api(`/api/v1/buckets/${encodeURIComponent(bucket)}/policy`, {
              method: "PUT", json: { policyJson: JSON.stringify(doc, null, 2) }
            });
          }
          showToast("Statement deleted", "success");
          loadBucketInspector(bucket);
        } catch (e) { showToast(e.message, "error"); }
      });

      const rwLines = (det.matchingRwRules || []).map((s) => `<li>${escapeHTML(s)}</li>`);
      $("bucket-rw-summary").innerHTML = rwLines.length
        ? `<ul class="plain-list">${rwLines.join("")}</ul>`
        : `<span class="muted">No custom R/W rules matching this bucket yet.</span>`;
    } catch (e) { showToast(e.message, "error"); }
  }

  function renderObjectsTable() {
    const q = ($("obj-filter-input")?.value || "").toLowerCase();
    const rows = state.allEntries.filter((e) => e.name.toLowerCase().includes(q));
    $("objects-tbody").innerHTML = rows.map((e) => `
      <tr>
        <td>${e.isDir
          ? `<button class="btn ghost small-btn open-dir" data-key="${escapeHTML(e.key)}">📁 ${escapeHTML(e.name)}</button>`
          : `📄 ${escapeHTML(e.name)}`}</td>
        <td>${e.isDir ? '<span class="badge">Folder</span>' : '<span class="badge admin">File</span>'}</td>
        <td>${e.isDir ? "-" : formatBytes(e.size)}</td>
        <td class="muted small">${e.isDir ? "-" : escapeHTML(new Date(e.lastModified).toLocaleString())}</td>
        <td class="actions">
          ${!e.isDir ? `<a class="btn small-btn" href="/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/download?key=${encodeURIComponent(e.key)}">Download</a>` : ""}
          <button class="btn danger small-btn del-obj" data-key="${escapeHTML(e.key)}">Delete</button>
        </td>
      </tr>
    `).join("") || `<tr><td colspan="5" class="muted">Folder is empty.</td></tr>`;
    document.querySelectorAll(".open-dir").forEach((el) => el.onclick = () => openBucket(state.currentBucket, el.dataset.key));
    document.querySelectorAll(".del-obj").forEach((el) => el.onclick = () => deleteObject(state.currentBucket, el.dataset.key));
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
      state.allEntries = data.entries || [];
      renderObjectsTable();
    } catch (e) { showToast(e.message, "error"); }
  }

  async function deleteBucket(name) {
    if (!confirm(`Delete bucket ${name}?`)) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(name)}`, { method: "DELETE" });
      showToast(`Deleted bucket ${name}`, "success");
      loadBuckets();
    } catch (e) { showToast(e.message, "error"); }
  }

  async function deleteObject(bucket, key) {
    if (!confirm(`Delete ${key}?`)) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(bucket)}/objects?key=${encodeURIComponent(key)}`, { method: "DELETE" });
      showToast(`Deleted ${key}`, "success");
      openBucket(bucket, state.currentPrefix);
    } catch (e) { showToast(e.message, "error"); }
  }

  async function loadMinIOUsers() {
    try {
      const [usersData, keysData, polData] = await Promise.all([
        api("/api/v1/iam/users"),
        api("/api/v1/iam/keys"),
        api("/api/v1/iam/policies").catch(() => ({ policies: [] }))
      ]);
      const iamUsers = usersData.users || [];
      if ($("attach-ak")) {
        $("attach-ak").innerHTML = iamUsers.map((u) => `<option value="${escapeHTML(u.accessKey)}">${escapeHTML(u.accessKey)}</option>`).join("");
      }
      if ($("attach-policy")) {
        $("attach-policy").innerHTML = (polData.policies || []).map((p) => `<option value="${escapeHTML(p.name)}">${escapeHTML(p.name)}</option>`).join("");
      }
      state.rootAccessKey = keysData.rootAccessKey || "";
      $("root-ak-badge").textContent = `Root Key: ${state.rootAccessKey || "-"}`;
      $("all-keys-tbody").innerHTML = (keysData.serviceAccounts || []).map((c) => `
        <tr>
          <td><code>${escapeHTML(c.accessKey)}</code></td>
          <td>${escapeHTML(c.parentUser || state.rootAccessKey || "-")}</td>
          <td>${escapeHTML(c.name || "-")}</td>
          <td><span class="badge">${escapeHTML(c.accountType || "service-account")}</span></td>
          <td><button class="btn danger small-btn global-svc-del" data-ak="${escapeHTML(c.accessKey)}">Revoke</button></td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">No service account keys found (Root key active).</td></tr>`;
      document.querySelectorAll(".global-svc-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Revoke key ${b.dataset.ak}?`)) return;
        try {
          await api(`/api/v1/iam/credentials/${encodeURIComponent(b.dataset.ak)}`, { method: "DELETE" });
          showToast(`Key ${b.dataset.ak} revoked`, "success");
          await loadMinIOUsers();
        } catch (e) { showToast(e.message, "error"); }
      });

      $("iam-users-tbody").innerHTML = (usersData.users || []).map((u) => {
        const isEnabled = u.status === "enabled" || u.status === "on";
        const statusLabel = isEnabled ? "enabled" : "disabled";
        return `
        <tr>
          <td><code>${escapeHTML(u.accessKey)}</code></td>
          <td><span class="badge ${isEnabled ? "standard-user" : "sudo"}">${escapeHTML(statusLabel)}</span></td>
          <td>${escapeHTML(u.policyName || "-")}</td>
          <td class="actions">
            <button class="btn small-btn iam-keys" data-ak="${escapeHTML(u.accessKey)}">Keys</button>
            <button class="btn small-btn iam-toggle" data-ak="${escapeHTML(u.accessKey)}" data-enabled="${!isEnabled}">
              ${isEnabled ? "Disable" : "Enable"}
            </button>
            <button class="btn danger small-btn iam-del" data-ak="${escapeHTML(u.accessKey)}">Delete</button>
          </td>
        </tr>
      `;
      }).join("") || `<tr><td colspan="4" class="muted">No MinIO IAM users created yet.</td></tr>`;
      document.querySelectorAll(".iam-keys").forEach((b) => b.onclick = () => loadServiceAccounts(b.dataset.ak));
      document.querySelectorAll(".iam-toggle").forEach((b) => b.onclick = async () => {
        const nextEnabled = b.dataset.enabled === "true";
        b.disabled = true;
        try {
          await api(`/api/v1/iam/users/${encodeURIComponent(b.dataset.ak)}/status`, {
            method: "PUT", json: { enabled: nextEnabled }
          });
          showToast(`User ${b.dataset.ak} ${nextEnabled ? "enabled" : "disabled"}`, "success");
          await loadMinIOUsers();
        } catch (e) {
          b.disabled = false;
          showToast(e.message, "error");
        }
      });
      document.querySelectorAll(".iam-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Delete MinIO user ${b.dataset.ak}?`)) return;
        try {
          await api(`/api/v1/iam/users/${encodeURIComponent(b.dataset.ak)}`, { method: "DELETE" });
          showToast(`User ${b.dataset.ak} deleted`, "success");
          await loadMinIOUsers();
        } catch (e) { showToast(e.message, "error"); }
      });
    } catch (e) { showToast(e.message, "error"); }
  }

  async function loadServiceAccounts(ak) {
    state.selectedMinIOUser = ak;
    $("svc-acc-title").textContent = `Access Keys for ${ak}`;
    $("svc-secret-banner").classList.add("hidden");
    const data = await api(`/api/v1/iam/users/${encodeURIComponent(ak)}/credentials`);
    $("svc-acc-tbody").innerHTML = (data.credentials || []).map((c) => `
      <tr>
        <td><code>${escapeHTML(c.accessKey)}</code></td>
        <td>${escapeHTML(c.name || "-")}</td>
        <td>${escapeHTML(c.accountType || "service-account")}</td>
        <td><button class="btn danger small-btn svc-del" data-ak="${escapeHTML(c.accessKey)}">Revoke</button></td>
      </tr>
    `).join("") || `<tr><td colspan="4" class="muted">No keys for this user yet.</td></tr>`;
    document.querySelectorAll(".svc-del").forEach((b) => b.onclick = async () => {
      await api(`/api/v1/iam/credentials/${encodeURIComponent(b.dataset.ak)}`, { method: "DELETE" });
      loadServiceAccounts(ak);
      loadMinIOUsers();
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
    } catch (e) { showToast(e.message, "error"); }
  }

  function renderPlainRules() {
    $("plain-rules-list").innerHTML = state.plainRules.map((r, i) =>
      `<li>${escapeHTML(r.summary || `${r.effect} ${r.accessLevel} on ${r.bucket}/${r.prefix}`)} <button class="btn ghost small-btn rm-rule" data-idx="${i}">&times;</button></li>`
    ).join("") || `<li class="muted">No rules added yet.</li>`;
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

  const FILE_CATEGORIES = {
    image: { label: "Images", exts: ["jpg", "jpeg", "png", "webp", "gif", "heic", "svg", "bmp", "tiff"] },
    video: { label: "Video", exts: ["mp4", "mov", "webm", "mkv", "avi", "flv", "m4v"] },
    audio: { label: "Audio", exts: ["mp3", "wav", "ogg", "aac", "flac", "m4a", "opus"] },
    document: { label: "Documents", exts: ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "csv", "json", "xml"] },
    archive: { label: "Archives", exts: ["zip", "tar", "gz", "7z", "rar"] }
  };

  function getCheckedExtensions() {
    return Array.from(document.querySelectorAll(".rw-ext-cb:checked")).map((cb) => cb.value);
  }

  function renderExtensionBoxes(preserveExisting = true) {
    const prev = preserveExisting ? new Set(getCheckedExtensions()) : null;
    const cats = Array.from(document.querySelectorAll(".rw-cat-cb:checked")).map((cb) => cb.value);
    $("rw-ext-boxes").innerHTML = cats.map((cat) => {
      const def = FILE_CATEGORIES[cat];
      if (!def) return "";
      return `
        <div class="ext-group" data-cat="${cat}">
          <div class="toolbar" style="margin-bottom:4px;">
            <strong class="small">${escapeHTML(def.label)} Extensions</strong>
            <div class="actions">
              <button type="button" class="btn ghost small-btn ext-all" data-cat="${cat}">Select All</button>
              <button type="button" class="btn ghost small-btn ext-none" data-cat="${cat}">Unselect All</button>
            </div>
          </div>
          <div class="ext-checks">
            ${def.exts.map((ext) => {
              const checked = prev ? prev.has(ext) : true;
              return `<label class="check-pill"><input type="checkbox" class="rw-ext-cb" data-cat="${cat}" value="${ext}" ${checked ? "checked" : ""}> .${ext}</label>`;
            }).join("")}
          </div>
        </div>
      `;
    }).join("");

    document.querySelectorAll(".ext-all").forEach((b) => b.onclick = () => {
      document.querySelectorAll(`.rw-ext-cb[data-cat="${b.dataset.cat}"]`).forEach((cb) => { cb.checked = true; });
      updateRWPreview();
    });
    document.querySelectorAll(".ext-none").forEach((b) => b.onclick = () => {
      document.querySelectorAll(`.rw-ext-cb[data-cat="${b.dataset.cat}"]`).forEach((cb) => { cb.checked = false; });
      updateRWPreview();
    });
    document.querySelectorAll(".rw-ext-cb").forEach((cb) => cb.onchange = () => updateRWPreview());
    updateRWPreview();
  }

  function updateRWPreview() {
    const effect = ($("rw-effect").value || "deny").toUpperCase();
    const ops = $("rw-op").value;
    const bucket = $("rw-bucket").value || "*";
    const prefix = $("rw-prefix").value ? `/${$("rw-prefix").value}` : "";
    const principal = $("rw-principal-select").value || "*";
    const cidr = $("rw-cidrs").value ? ` from IP [${$("rw-cidrs").value}]` : "";
    const ua = $("rw-uas").value ? ($("rw-ua-mode").value === "require" ? ` if User-Agent NOT in [${$("rw-uas").value}]` : ` for User-Agent [${$("rw-uas").value}]`) : "";
    const exts = getCheckedExtensions();
    const extTxt = exts.length ? ($("rw-ext-mode").value === "require" ? ` if ext NOT in [${exts.join(", ")}]` : ` for ext [${exts.join(", ")}]`) : "";
    const rx = $("rw-regex").value ? ($("rw-regex-mode").value === "require" ? ` if key does NOT match ${$("rw-regex").value}` : ` matching ${$("rw-regex").value}`) : "";
    const owner = $("rw-owner").checked ? " (including Root/Owner)" : "";
    $("rw-live-preview").innerHTML = `<strong>Rule Preview:</strong> <span class="badge ${effect === "DENY" ? "sudo" : "standard-user"}">${escapeHTML(effect)}</span> [${escapeHTML(ops)}] on <strong>${escapeHTML(bucket + prefix)}</strong> for <strong>${escapeHTML(principal)}</strong>${escapeHTML(cidr)}${escapeHTML(ua)}${escapeHTML(extTxt)}${escapeHTML(rx)}${escapeHTML(owner)}`;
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
          <td><span class="badge ${r.enabled ? "standard-user" : ""}">${r.enabled ? "Active" : "Disabled"}</span></td>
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
    } catch (e) { showToast(e.message, "error"); }
  }

  async function loadMonitoring() {
    try {
      const mon = await api("/api/v1/monitoring");
      $("mon-nodes-tbody").innerHTML = (mon.nodes || []).map((n) => `
        <tr>
          <td><strong>${escapeHTML(n.endpoint)}</strong></td>
          <td><span class="badge ${n.isLeader ? "admin" : ""}">${n.isLeader ? "Leader" : "Peer"}</span></td>
          <td>${escapeHTML(n.numCpu || "-")}</td>
          <td>${formatBytes(n.memAlloc || 0)}</td>
          <td>${escapeHTML(n.uptime || 0)}s</td>
          <td class="small">${Object.entries(n.network || {}).map(([k, v]) => `<code>${escapeHTML(k)}</code>: ${escapeHTML(v)}`).join("<br>") || "-"}</td>
        </tr>
      `).join("");
      $("mon-activity-tbody").innerHTML = (mon.consoleActivity || []).map((a) => `
        <tr>
          <td class="small">${escapeHTML(new Date(a.time).toLocaleString())}</td>
          <td><strong>${escapeHTML(a.username)}</strong></td>
          <td><span class="badge ${escapeHTML(a.role)}">${escapeHTML(a.role)}</span></td>
          <td class="mono">${escapeHTML(a.sourceIp)}</td>
          <td class="small">${escapeHTML(a.action)}${a.detail ? " — " + escapeHTML(a.detail) : ""}</td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">No console activity recorded yet.</td></tr>`;
      $("mon-logs-tbody").innerHTML = (mon.serverLogs || []).map((l) => `
        <tr>
          <td class="small">${escapeHTML(l.time || "")}</td>
          <td><span class="badge">${escapeHTML(l.level || "INFO")}</span></td>
          <td class="small">${escapeHTML(l.message || "")}</td>
        </tr>
      `).join("") || `<tr><td colspan="3" class="muted">No buffered server logs available.</td></tr>`;
    } catch (e) { showToast(e.message, "error"); }
  }

  async function loadConsoleUsers() {
    try {
      const data = await api("/api/v1/console/users");
      $("cu-tbody").innerHTML = (data.users || []).map((u) => `
        <tr>
          <td><strong>${escapeHTML(u.username)}</strong></td>
          <td><span class="badge ${escapeHTML(u.role)}">${escapeHTML(u.role)}</span></td>
          <td><span class="badge ${u.enabled ? "standard-user" : "sudo"}">${u.enabled ? "Active" : "Disabled"}</span></td>
          <td class="small">${escapeHTML((u.allowedBuckets || []).join(", ") || "All Buckets")}</td>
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
        } catch (e) { showToast(e.message, "error"); }
      });
      document.querySelectorAll(".cu-del").forEach((b) => b.onclick = async () => {
        if (!confirm(`Delete console user ${b.dataset.u}?`)) return;
        try {
          await api(`/api/v1/console/users/${encodeURIComponent(b.dataset.u)}`, { method: "DELETE" });
          loadConsoleUsers();
        } catch (e) { showToast(e.message, "error"); }
      });
    } catch (e) { showToast(e.message, "error"); }
  }

  async function loadAccount() {
    try {
      const me = await api("/api/v1/auth/me");
      state.user = me.user;
      state.sessionExpires = me.sessionExpires || "";
      state.tlsActive = !!me.tlsActive;
      state.recentActivity = me.recentActivity || [];
    } catch (_) {}

    const u = state.user;
    const initials = (u.username || "U").slice(0, 2).toUpperCase();
    const buckets = (u.allowedBuckets || []).length ? u.allowedBuckets.join(", ") : "All Buckets (*)";
    $("account-profile-box").innerHTML = `
      <div style="display:flex;align-items:center;gap:14px;">
        <div class="avatar lg">${escapeHTML(initials)}</div>
        <div>
          <div style="font-size:17px;font-weight:700;">${escapeHTML(u.username)}</div>
          <div class="top-gap-sm">
            <span class="badge ${escapeHTML(u.role)}">${escapeHTML(u.role)}</span>
            <span class="badge standard-user">${u.enabled ? "Active" : "Disabled"}</span>
          </div>
        </div>
      </div>
      <div class="kv-list small top-gap">
        <div class="kv-row"><span class="muted">Allowed Bucket Scope</span><strong>${escapeHTML(buckets)}</strong></div>
        <div class="kv-row"><span class="muted">Account Created</span><span>${escapeHTML(u.createdAt ? new Date(u.createdAt).toLocaleString() : "-")}</span></div>
        <div class="kv-row"><span class="muted">Last Updated</span><span>${escapeHTML(u.updatedAt ? new Date(u.updatedAt).toLocaleString() : "-")}</span></div>
      </div>
    `;

    const capsByRole = {
      "sudo": [
        "Full Console User & Role Hierarchy Management (create/disable/delete sudo, admin, standard-user)",
        "Full MinIO S3 User, Root/Service-Account Key, Policy & Custom R/W Rule Administration",
        "Full Cluster Telemetry, Server Logs, Bucket & Object Management"
      ],
      "admin": [
        "Manage MinIO S3 Users, Access Keys, IAM Policies, Bucket Policies & Custom R/W Rules",
        "Create/Delete Buckets, Folders & Objects across the cluster",
        "Restricted from Console User & Role Management (SUDO only)"
      ],
      "standard-user": [
        "Browse, Upload, Download & Delete files within assigned Bucket Scope",
        "View Cluster Overview and manage own Console Password",
        "Restricted from IAM, Policy, R/W Rules & Console User Administration"
      ]
    };
    $("account-role-caps").innerHTML = (capsByRole[u.role] || []).map((c) => `<li>${escapeHTML(c)}</li>`).join("");

    $("account-session-box").innerHTML = `
      <div class="kv-row"><span class="muted">Session Token</span><span class="badge standard-user">HMAC-SHA256 HttpOnly</span></div>
      <div class="kv-row"><span class="muted">CSRF Protection</span><span class="badge standard-user">Enforced (X-CSRF-Token)</span></div>
      <div class="kv-row"><span class="muted">Transport TLS</span><span class="badge ${state.tlsActive ? "standard-user" : "warn"}">${state.tlsActive ? "HTTPS Active" : "HTTP (Use SSH Tunnel)"}</span></div>
      <div class="kv-row"><span class="muted">Session Expires</span><span>${escapeHTML(state.sessionExpires ? new Date(state.sessionExpires).toLocaleString() : "12h")}</span></div>
    `;

    $("account-activity-tbody").innerHTML = (state.recentActivity || []).map((a) => `
      <tr>
        <td class="small">${escapeHTML(new Date(a.time).toLocaleString())}</td>
        <td class="mono">${escapeHTML(a.sourceIp)}</td>
        <td><span class="badge">${escapeHTML(a.action)}</span></td>
        <td class="small">${escapeHTML(a.detail || "-")}</td>
      </tr>
    `).join("") || `<tr><td colspan="4" class="muted">No recent activity in this session.</td></tr>`;
  }

  // Event bindings
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.onclick = () => switchTab(btn.dataset.tab);
  });
  document.querySelectorAll(".bsub-tab").forEach((b) => {
    b.onclick = () => switchBucketSubTab(b.dataset.btab);
  });

  if ($("refresh-overview-btn")) $("refresh-overview-btn").onclick = () => loadOverview();
  if ($("bucket-filter-input")) $("bucket-filter-input").oninput = () => renderBucketsTable();
  if ($("obj-filter-input")) $("obj-filter-input").oninput = () => renderObjectsTable();

  $("login-form").onsubmit = async (ev) => {
    ev.preventDefault();
    $("login-error").classList.add("hidden");
    try {
      const res = await api("/api/v1/auth/login", {
        method: "POST",
        json: { username: $("login-user").value, password: $("login-pass").value }
      });
      setLoggedIn(res);
    } catch (e) {
      $("login-error").textContent = e.message;
      $("login-error").classList.remove("hidden");
    }
  };

  $("logout-btn").onclick = async () => {
    await api("/api/v1/auth/logout", { method: "POST" }).catch(() => {});
    setLoggedOut();
  };

  $("goto-rwrules-btn").onclick = () => switchTab("rwrules");
  if ($("add-bucket-rwrule-btn")) {
    $("add-bucket-rwrule-btn").onclick = async () => {
      const b = state.currentBucket || "*";
      switchTab("rwrules");
      await populateBucketAndUserSelects();
      $("rw-bucket").value = b;
      updateRWPreview();
    };
  }

  $("bp-cancel-edit-btn").onclick = () => {
    state.editingStmtIdx = -1;
    $("bp-form-title").textContent = "Add Bucket Policy Statement";
    $("bp-cancel-edit-btn").classList.add("hidden");
  };

  $("bp-add-stmt-btn").onclick = async () => {
    let doc = { Version: "2012-10-17", Statement: [] };
    const raw = $("bpol-json").value.trim();
    if (raw) {
      try { doc = JSON.parse(raw); } catch (e) { showToast("Invalid existing JSON", "error"); return; }
      if (!Array.isArray(doc.Statement)) doc.Statement = [];
    }
    const level = $("bp-level").value;
    const actionsMap = {
      read: ["s3:GetObject"],
      write: ["s3:PutObject", "s3:DeleteObject", "s3:AbortMultipartUpload"],
      readwrite: ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"],
      all: ["s3:*"]
    };
    const pfx = ($("bp-prefix").value || "*").replace(/^\/+/, "");
    const res = pfx === "*" || pfx === ""
      ? [`arn:aws:s3:::${state.currentBucket}`, `arn:aws:s3:::${state.currentBucket}/*`]
      : [`arn:aws:s3:::${state.currentBucket}/${pfx}`];
    const existingSid = state.editingStmtIdx >= 0 && doc.Statement[state.editingStmtIdx]?.Sid
      ? doc.Statement[state.editingStmtIdx].Sid
      : `Rule_${Date.now()}`;
    const stmt = {
      Sid: existingSid,
      Effect: $("bp-effect").value,
      Principal: { AWS: ["*"] },
      Action: actionsMap[level] || ["s3:GetObject"],
      Resource: res
    };
    const cidrs = $("bp-cidr").value.split(",").map((s) => s.trim()).filter(Boolean);
    if (cidrs.length > 0) {
      stmt.Condition = { IpAddress: { "aws:SourceIp": cidrs } };
    }
    if (state.editingStmtIdx >= 0 && state.editingStmtIdx < doc.Statement.length) {
      doc.Statement[state.editingStmtIdx] = stmt;
    } else {
      doc.Statement.push(stmt);
    }
    const nextJSON = JSON.stringify(doc, null, 2);
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/policy`, {
        method: "PUT", json: { policyJson: nextJSON }
      });
      showToast(state.editingStmtIdx >= 0 ? "Statement updated" : "Statement added", "success");
      loadBucketInspector(state.currentBucket);
    } catch (e) { showToast(e.message, "error"); }
  };

  $("save-bpol-btn").onclick = async () => {
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/policy`, {
        method: "PUT", json: { policyJson: $("bpol-json").value }
      });
      showToast("Bucket policy saved", "success");
      loadBucketInspector(state.currentBucket);
    } catch (e) { showToast(e.message, "error"); }
  };

  $("del-bpol-btn").onclick = async () => {
    if (!confirm(`Delete bucket policy for ${state.currentBucket}?`)) return;
    try {
      await api(`/api/v1/buckets/${encodeURIComponent(state.currentBucket)}/policy`, { method: "DELETE" });
      showToast("Bucket policy deleted", "success");
      loadBucketInspector(state.currentBucket);
    } catch (e) { showToast(e.message, "error"); }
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
      showToast("Bucket created", "success");
      loadBuckets();
    } catch (e) { showToast(e.message, "error"); }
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
    } catch (e) { showToast(e.message, "error"); }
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
      showToast(`Uploaded ${file.name}`, "success");
      openBucket(state.currentBucket, state.currentPrefix);
    } catch (e) { showToast(e.message, "error"); }
  };

  $("iam-create-btn").onclick = async () => {
    try {
      await api("/api/v1/iam/users", {
        method: "POST",
        json: { accessKey: $("iam-new-ak").value, secretKey: $("iam-new-sk").value }
      });
      $("iam-new-ak").value = "";
      $("iam-new-sk").value = "";
      showToast("MinIO user created", "success");
      loadMinIOUsers();
    } catch (e) { showToast(e.message, "error"); }
  };

  $("svc-create-btn").onclick = async () => {
    if (!state.selectedMinIOUser) {
      showToast("Select a MinIO user or Root first", "error");
      return;
    }
    try {
      const cred = await api(`/api/v1/iam/users/${encodeURIComponent(state.selectedMinIOUser)}/credentials`, {
        method: "POST", json: { name: $("svc-name").value }
      });
      $("svc-secret-banner").textContent = `New Credential — AccessKey: ${cred.accessKey} | SecretKey: ${cred.secretKey} (save now, shown once)`;
      $("svc-secret-banner").classList.remove("hidden");
      loadServiceAccounts(state.selectedMinIOUser);
      loadMinIOUsers();
    } catch (e) { showToast(e.message, "error"); }
  };

  $("add-plain-rule-btn").onclick = async () => {
    state.plainRules.push({
      effect: $("rule-effect").value,
      accessLevel: $("rule-level").value,
      bucket: $("rule-bucket").value || "*",
      prefix: $("rule-prefix").value || ""
    });
    try { await syncPlainToJSON(); } catch (e) { showToast(e.message, "error"); }
  };

  $("clear-plain-rules-btn").onclick = () => {
    state.plainRules = [];
    $("pol-json").value = "";
    renderPlainRules();
  };

  $("explain-json-btn").onclick = async () => {
    try {
      const res = await api("/api/v1/iam/policies/explain", { method: "POST", json: { policyJson: $("pol-json").value } });
      state.plainRules = res.plainRules || [];
      renderPlainRules();
    } catch (e) { showToast(e.message, "error"); }
  };

  $("save-policy-btn").onclick = async () => {
    try {
      await api("/api/v1/iam/policies", {
        method: "POST", json: { name: $("pol-name").value, policyJson: $("pol-json").value }
      });
      showToast("Policy saved", "success");
      loadPolicies();
    } catch (e) { showToast(e.message, "error"); }
  };

  $("attach-btn").onclick = async () => {
    try {
      await api("/api/v1/iam/policies/attach", {
        method: "POST", json: { accessKey: $("attach-ak").value, policyName: $("attach-policy").value }
      });
      showToast("Policy attached", "success");
    } catch (e) { showToast(e.message, "error"); }
  };

  $("refresh-mon-btn").onclick = () => loadMonitoring();
  $("root-svc-create-btn").onclick = () => {
    if (state.rootAccessKey) loadServiceAccounts(state.rootAccessKey);
  };

  ["rw-effect", "rw-op", "rw-bucket", "rw-prefix", "rw-principal-select", "rw-cidrs", "rw-uas", "rw-ua-mode", "rw-ext-mode", "rw-regex", "rw-regex-mode", "rw-owner"].forEach((id) => {
    if ($(id)) $(id).addEventListener("input", updateRWPreview);
    if ($(id)) $(id).addEventListener("change", updateRWPreview);
  });
  document.querySelectorAll(".rw-cat-cb").forEach((cb) => {
    cb.onchange = () => renderExtensionBoxes(false);
  });

  $("tpl-protect-folder").onclick = () => {
    $("rw-name").value = "Protect folder from writes";
    $("rw-effect").value = "deny";
    $("rw-op").value = "write,delete";
    $("rw-prefix").value = "dd/*";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "";
    $("rw-regex").value = "";
    $("rw-regex-mode").value = "forbid";
    $("rw-owner").checked = true;
    updateRWPreview();
  };
  $("tpl-folder-regex").onclick = () => {
    $("rw-name").value = "Require 10-digit 535/536 folder";
    $("rw-effect").value = "deny";
    $("rw-op").value = "write";
    $("rw-prefix").value = "";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "";
    $("rw-uas").value = "";
    $("rw-ua-mode").value = "forbid";
    $("rw-regex").value = "^(535|536)[0-9]{7}(/|$)";
    $("rw-regex-mode").value = "require";
    $("rw-owner").checked = true;
    updateRWPreview();
  };
  $("tpl-block-ua").onclick = () => {
    $("rw-name").value = "Block specific User-Agents";
    $("rw-effect").value = "deny";
    $("rw-op").value = "read,write,delete,list";
    $("rw-prefix").value = "*";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "";
    $("rw-uas").value = "curl, python-requests";
    $("rw-ua-mode").value = "forbid";
    $("rw-regex").value = "";
    $("rw-regex-mode").value = "forbid";
    $("rw-owner").checked = true;
    updateRWPreview();
  };
  $("tpl-block-ip").onclick = () => {
    $("rw-name").value = "Block CIDR on bucket";
    $("rw-effect").value = "deny";
    $("rw-op").value = "read,write,delete,list";
    $("rw-prefix").value = "*";
    $("rw-principal-select").value = "*";
    $("rw-cidrs").value = "198.51.100.0/24";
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
    const uas = $("rw-uas").value.split(",").map((s) => s.trim()).filter(Boolean);
    const exts = getCheckedExtensions();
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
          keyRegex: $("rw-regex").value.trim(),
          keyRegexMode: $("rw-regex-mode").value,
          allowedExtensions: exts,
          extensionsMode: $("rw-ext-mode").value,
          userAgents: uas,
          userAgentMode: $("rw-ua-mode").value,
          principals: [principal],
          sourceCidrs: cidrs,
          enforceOnOwner: $("rw-owner").checked
        }
      });
      $("rw-name").value = "";
      showToast("Custom R/W rule saved", "success");
      loadRWRules();
    } catch (e) { showToast(e.message, "error"); }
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
      showToast("Console user created", "success");
      loadConsoleUsers();
    } catch (e) { showToast(e.message, "error"); }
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
      showToast("Console password updated", "success");
    } catch (e) { showToast(e.message, "error"); }
  };

  // Boot session check & i18n
  if (window.consoleI18n) {
    window.consoleI18n.apply();
    document.querySelectorAll(".lang-select").forEach((sel) => {
      sel.onchange = () => {
        window.consoleI18n.setLang(sel.value);
        const activeNav = document.querySelector(".nav-item.active");
        if (activeNav && state.user) switchTab(activeNav.dataset.tab);
      };
    });
  }
  api("/api/v1/auth/me")
    .then((res) => setLoggedIn(res))
    .catch(() => setLoggedOut());
})();
