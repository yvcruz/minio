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
    editingRuleId: "",
    rwWizardStep: 1,
    rwWizardStayInBucket: false,
    selectedMinIOUser: "",
    rootAccessKey: ""
  };

  const roleRank = { "standard-user": 1, "admin": 2, "sudo": 3 };
  const $ = (id) => document.getElementById(id);
  const t = (k) => (window.consoleI18n ? window.consoleI18n.t(k) : k);
  const isEs = () => (window.consoleI18n ? window.consoleI18n.getLang() : "es") === "es";

  function translatePolicyText(text) {
    if (!isEs() || !text) return text || "";
    return String(text)
      .replace(/^Allow read access/g, "Permitir lectura")
      .replace(/^Allow write\/delete access/g, "Permitir escritura/borrado")
      .replace(/^Allow read and write access/g, "Permitir lectura y escritura")
      .replace(/^Allow all S3 operations/g, "Permitir todas las operaciones S3")
      .replace(/^Deny read access/g, "Denegar lectura")
      .replace(/^Deny write\/delete access/g, "Denegar escritura/borrado")
      .replace(/^Deny write access/g, "Denegar escritura")
      .replace(/^Deny all S3 operations/g, "Denegar todas las operaciones S3")
      .replace(/ on bucket '([^']+)'/g, " en el bucket '$1'")
      .replace(/ under path '([^']+)'/g, " bajo la ruta '$1'")
      .replace(/ when source IP is in /g, " cuando la IP origen está en ")
      .replace(/ when source IP is NOT in /g, " cuando la IP origen NO está en ")
      .replace(/No bucket policy is attached \(private by default; only authenticated IAM users with permissions or Root can access\)\./g, "No hay política de bucket asignada (privado por defecto; solo usuarios IAM autorizados o Root).")
      .replace(/Public\/anonymous access is allowed by:/g, "Acceso público/anónimo permitido por:")
      .replace(/Explicit Deny statements active:/g, "Denegaciones explícitas activas:")
      .replace(/Custom R\/W rules active on this bucket:/g, "Reglas R/W personalizadas activas en este bucket:")
      .replace(/Explicit Deny wins over any Allow, including authenticated IAM users\./g, "Una denegación explícita prevalece sobre cualquier permiso, incluso para usuarios IAM autenticados.");
  }

  function describeRWRuleLocal(r) {
    if (!isEs()) return r.plainSummary || "";
    const ops = (r.operations || []).join(", ") || "all";
    const target = r.prefix ? `${r.bucket || "*"}/${r.prefix}` : (r.bucket || "*");
    const principals = (r.principals && r.principals.length ? r.principals : ["*"]).join(", ");
    const parts = [];
    if (r.sourceCidrs && r.sourceCidrs.length) parts.push(`desde IP [${r.sourceCidrs.join(", ")}]`);
    if (r.userAgents && r.userAgents.length) {
      parts.push(r.userAgentMode === "require"
        ? `si User-Agent NO está en [${r.userAgents.join(", ")}]`
        : `para User-Agent [${r.userAgents.join(", ")}]`);
    }
    if (r.allowedExtensions && r.allowedExtensions.length) {
      parts.push(r.extensionsMode === "forbid"
        ? `para extensiones [${r.allowedExtensions.join(", ")}]`
        : `si extensión NO está en [${r.allowedExtensions.join(", ")}]`);
    }
    if (r.keyRegex) {
      parts.push(r.keyRegexMode === "require"
        ? `si la ruta NO cumple regex "${r.keyRegex}"`
        : `si la ruta cumple regex "${r.keyRegex}"`);
    }
    const cond = parts.length ? " " + parts.join(" ") : "";
    const owner = r.enforceOnOwner ? " (incluyendo Root/Owner)" : "";
    const verb = (r.effect || "deny").toLowerCase() === "allow" ? "PERMITIR" : "DENEGAR";
    return `${verb} [${ops}] en '${target}' para [${principals}]${cond}${owner}`;
  }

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

  function formatUptime(sec) {
    const s = Math.max(0, Number(sec || 0));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m`;
    return `${s}s`;
  }

  async function loadOverview() {
    try {
      const info = await api("/api/v1/cluster/info");
      $("fork-version-badge").textContent = `v${info.forkVersion || ""}`;

      if ($("cluster-meta-strip")) {
        $("cluster-meta-strip").innerHTML = `
          <span><strong>Release:</strong> <span class="mono">${escapeHTML(info.releaseTag || "-")}</span></span>
          <span><strong>Commit:</strong> <code>${escapeHTML((info.commitId || "").slice(0, 12) || "-")}</code></span>
          <span><strong>${isEs() ? "Capa de almacenamiento" : "Storage layer"}:</strong> ${info.objectLayerOk ? t("state_online") : (isEs() ? "Inicializando" : "Initializing")}</span>
        `;
      }

      const renderCards = (det) => {
        const nodes = det ? (det.nodes || []) : [];
        const nodesOnline = nodes.filter((n) => n.state === "online").length;
        const nodesTotal = nodes.length;
        const hasOffline = det && det.offlineDrives > 0;
        const healthClass = !det ? "kpi-info" : (hasOffline ? "kpi-warn" : "kpi-healthy");
        const healthText = !det ? t("kpi_loading") : (hasOffline ? t("system_degraded") : t("system_healthy"));

        const onlineDrives = det ? (det.onlineDrives || 0) : 0;
        const offlineDrives = det ? (det.offlineDrives || 0) : 0;
        const totalDrives = onlineDrives + offlineDrives;
        const drivePct = totalDrives > 0 ? (onlineDrives / totalDrives) * 100 : 0;
        const driveFillClass = offlineDrives > 0 ? "progress-fill-warn" : "progress-fill-ok";

        const pct = det && det.totalCapacity > 0 ? Math.min(100, (det.usedCapacity / det.totalCapacity) * 100) : 0;
        const freeBytes = det && det.totalCapacity > det.usedCapacity ? (det.totalCapacity - det.usedCapacity) : 0;
        const capFillClass = pct >= 90 ? "progress-fill-danger" : (pct >= 75 ? "progress-fill-warn" : "");
        const capCardClass = pct >= 90 ? "kpi-danger" : (pct >= 75 ? "kpi-warn" : "kpi-info");

        const fmtNum = (n) => Number(n || 0).toLocaleString();

        $("cluster-cards").innerHTML = `
          <div class="kpi-card ${healthClass}">
            <div class="kpi-head"><span>${escapeHTML(t("kpi_health"))}</span><span class="badge ${hasOffline ? "warn" : "standard-user"}">${escapeHTML(healthText)}</span></div>
            <div class="kpi-big">${det ? `${nodesOnline} / ${nodesTotal}` : "-"}</div>
            <div class="kpi-sub">${escapeHTML(t("kpi_nodes_online"))} · IAM ${info.iamInitialized ? "OK" : "-"}</div>
          </div>
          <div class="kpi-card ${offlineDrives > 0 ? "kpi-warn" : "kpi-healthy"}">
            <div class="kpi-head"><span>${escapeHTML(t("kpi_drives"))}</span><span class="badge ${offlineDrives > 0 ? "warn" : "standard-user"}">${det ? `${drivePct.toFixed(0)}%` : "-"}</span></div>
            <div class="kpi-big">${det ? `${onlineDrives} / ${totalDrives}` : t("kpi_loading")}</div>
            <div class="kpi-sub">${det ? `${onlineDrives} ${t("kpi_drives_online")} · ${offlineDrives} ${t("state_offline").toLowerCase()}` : ""}</div>
            <div class="progress-track-lg"><div class="${driveFillClass}" style="width:${drivePct.toFixed(1)}%"></div></div>
          </div>
          <div class="kpi-card ${capCardClass}">
            <div class="kpi-head"><span>${escapeHTML(t("kpi_capacity"))}</span><span class="badge">${det ? `${pct.toFixed(1)}%` : "-"}</span></div>
            <div class="kpi-big">${det ? formatBytes(det.usedCapacity) : t("kpi_loading")}</div>
            <div class="kpi-sub">${det ? `${formatBytes(det.totalCapacity)} total · ${formatBytes(freeBytes)} ${t("kpi_free")}` : ""}</div>
            <div class="progress-track-lg"><div class="progress-fill ${capFillClass}" style="width:${pct.toFixed(1)}%"></div></div>
          </div>
          <div class="kpi-card kpi-info">
            <div class="kpi-head"><span>${escapeHTML(t("kpi_objects"))}</span><span class="badge admin">${escapeHTML(info.bucketCount)} buckets</span></div>
            <div class="kpi-big">${det ? fmtNum(det.objectsCount) : t("kpi_loading")}</div>
            <div class="kpi-sub">${det ? `${t("kpi_objects_lbl")} · ${fmtNum(det.versionsCount)} ${t("kpi_versions_lbl")}` : ""}</div>
          </div>
        `;
      };
      renderCards(null);

      api("/api/v1/cluster/details").then((det) => {
        renderCards(det);
        $("topbar-health-pill").textContent = det.offlineDrives > 0
          ? `${det.offlineDrives} ${t("drives_offline_lbl")}`
          : t("system_healthy");
        $("topbar-health-pill").className = `badge ${det.offlineDrives > 0 ? "warn" : "standard-user"}`;
        $("nodes-tbody").innerHTML = (det.nodes || []).map((n) => `
          <tr>
            <td>
              <strong>${escapeHTML(n.endpoint)}</strong>
              ${n.isLeader ? `<span class="badge admin" style="margin-left:6px;">Leader</span>` : ""}
            </td>
            <td>
              <span class="badge ${n.state === "online" ? "standard-user" : "sudo"}">${escapeHTML(n.state === "online" ? t("state_online") : t("state_offline"))}</span>
              <div class="muted small" style="margin-top:4px;">↑ ${escapeHTML(formatUptime(n.uptime))}</div>
            </td>
            <td class="small">
              <div><strong>${escapeHTML(n.numCpu || "-")}</strong> CPUs</div>
              <div class="muted">${formatBytes(n.memAlloc || 0)} Go</div>
            </td>
            <td><strong>${n.drivesOk}/${n.drivesTotal}</strong> OK</td>
            <td class="small">${(n.drives || []).map((d) => {
              const dp = d.totalSpace > 0 ? Math.min(100, (d.usedSpace / d.totalSpace) * 100) : 0;
              const dState = d.state === "ok" || d.state === "online" ? t("state_online") : escapeHTML(d.state);
              return `<div style="margin-bottom:6px;"><code>${escapeHTML(d.path)}</code> (${escapeHTML(dState)}, ${formatBytes(d.usedSpace)}/${formatBytes(d.totalSpace)})<div class="progress-track"><div class="progress-fill" style="width:${dp.toFixed(1)}%"></div></div></div>`;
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
        <td><span class="badge ${b.hasPolicy ? "admin" : ""}">${b.hasPolicy ? (isEs() ? "Política activa" : "Active policy") : (isEs() ? "Ninguna" : "None")}</span></td>
        <td class="muted small">${escapeHTML(new Date(b.created).toLocaleString())}</td>
        <td class="actions">
          <button class="btn small-btn open-bucket" data-bucket="${escapeHTML(b.name)}">${escapeHTML(t("btn_explore"))}</button>
          <button class="btn small-btn open-bpol" data-bucket="${escapeHTML(b.name)}">${escapeHTML(t("btn_policy"))}</button>
          <button class="btn small-btn open-brules" data-bucket="${escapeHTML(b.name)}">${escapeHTML(t("btn_rw_rules"))}</button>
          ${isAdmin ? `<button class="btn danger small-btn del-bucket" data-bucket="${escapeHTML(b.name)}">${escapeHTML(t("btn_delete"))}</button>` : ""}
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
      $("bucket-effective-summary").innerHTML = (det.policySummary || []).map((line) => `<li>${escapeHTML(translatePolicyText(line))}</li>`).join("") ||
        `<li class="muted">${isEs() ? "Sin resumen de política disponible." : "No policy summary available."}</li>`;
      $("bucket-plain-tbody").innerHTML = rules.map((r, idx) => `
        <tr>
          <td>${idx + 1}</td>
          <td class="mono">${escapeHTML(r.sid || "-")}</td>
          <td><span class="badge ${r.effect === "Deny" ? "sudo" : "standard-user"}">${escapeHTML(r.effect)}</span></td>
          <td class="small">${escapeHTML(translatePolicyText(r.summary))}</td>
          <td class="actions">
            ${isAdmin ? `<button class="btn small-btn bp-edit-stmt" data-idx="${idx}">${escapeHTML(t("btn_edit"))}</button>
            <button class="btn danger small-btn bp-del-stmt" data-idx="${idx}">${escapeHTML(t("btn_delete"))}</button>` : `<span class="muted small">Read-only</span>`}
          </td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">${isEs() ? "No hay declaraciones de política definidas en este bucket." : "No bucket policy statements defined on this bucket."}</td></tr>`;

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

      if ($("bucket-rw-tbody")) {
        const rwRes = await api("/api/v1/rwrules").catch(() => ({ rules: [] }));
        const bucketRules = (rwRes.rules || []).filter((r) => !r.bucket || r.bucket === "*" || r.bucket === bucket);
        $("bucket-rw-tbody").innerHTML = bucketRules.map((r) => `
          <tr>
            <td><strong>${escapeHTML(r.name)}</strong></td>
            <td class="small"><span class="badge ${r.effect === "deny" ? "sudo" : "standard-user"}">${escapeHTML((r.effect || "deny").toUpperCase())}</span> ${escapeHTML(describeRWRuleLocal(r))}</td>
            <td><span class="badge ${r.enabled ? "standard-user" : ""}">${escapeHTML(r.enabled ? t("status_active") : t("status_disabled"))}</span></td>
            <td class="actions">
              ${isAdmin ? `
                <button class="btn small-btn brw-edit" data-id="${escapeHTML(r.id)}">${escapeHTML(t("btn_edit"))}</button>
                <button class="btn small-btn brw-toggle" data-id="${escapeHTML(r.id)}">${escapeHTML(r.enabled ? t("btn_disable") : t("btn_enable"))}</button>
                <button class="btn danger small-btn brw-del" data-id="${escapeHTML(r.id)}">${escapeHTML(t("btn_delete"))}</button>
              ` : `<span class="muted small">-</span>`}
            </td>
          </tr>
        `).join("") || `<tr><td colspan="4" class="muted">${isEs() ? "No hay reglas R/W personalizadas para este bucket." : "No custom R/W rules matching this bucket yet."}</td></tr>`;

        const byId = new Map(bucketRules.map((r) => [r.id, r]));
        document.querySelectorAll(".brw-edit").forEach((b) => b.onclick = () => {
          const rule = byId.get(b.dataset.id);
          if (rule) openRWWizard(rule, { stayInBucket: true });
        });
        document.querySelectorAll(".brw-toggle").forEach((b) => b.onclick = async () => {
          const rule = byId.get(b.dataset.id);
          if (!rule) return;
          try {
            rule.enabled = !rule.enabled;
            await api("/api/v1/rwrules", { method: "POST", json: rule });
            showToast(rule.enabled ? t("status_active") : t("status_disabled"), "success");
            loadBucketInspector(bucket);
          } catch (e) { showToast(e.message, "error"); }
        });
        document.querySelectorAll(".brw-del").forEach((b) => b.onclick = async () => {
          if (!confirm(isEs() ? "¿Eliminar esta regla R/W?" : "Delete R/W rule?")) return;
          try {
            await api(`/api/v1/rwrules/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
            showToast(isEs() ? "Regla eliminada" : "Rule deleted", "success");
            loadBucketInspector(bucket);
          } catch (e) { showToast(e.message, "error"); }
        });
      }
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
      const rootRow = state.rootAccessKey ? `
        <tr>
          <td><code>${escapeHTML(state.rootAccessKey)}</code></td>
          <td><span class="muted">-</span></td>
          <td>MINIO_ROOT_USER</td>
          <td><span class="badge sudo">root</span></td>
          <td class="actions">
            <button class="btn small-btn root-svc-open">${isEs() ? "Service accounts" : "Service accounts"}</button>
            <span class="muted small">${isEs() ? "Inmutable (env)" : "Immutable (env)"}</span>
          </td>
        </tr>
      ` : "";
      const svcRows = (keysData.serviceAccounts || []).map((c) => `
        <tr>
          <td><code>${escapeHTML(c.accessKey)}</code></td>
          <td>${escapeHTML(c.parentUser || state.rootAccessKey || "-")}</td>
          <td>${escapeHTML(c.name || "-")}</td>
          <td><span class="badge">${escapeHTML(c.accountType || "service-account")}</span></td>
          <td><button class="btn danger small-btn global-svc-del" data-ak="${escapeHTML(c.accessKey)}">${isEs() ? "Revocar" : "Revoke"}</button></td>
        </tr>
      `).join("");
      $("all-keys-tbody").innerHTML = (rootRow + svcRows) || `<tr><td colspan="5" class="muted">${isEs() ? "No hay llaves activas." : "No active access keys found."}</td></tr>`;
      if (document.querySelector(".root-svc-open")) {
        document.querySelector(".root-svc-open").onclick = () => loadServiceAccounts(state.rootAccessKey);
      }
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
    const cidr = $("rw-cidrs").value ? ` ${isEs() ? "desde IP" : "from IP"} [${$("rw-cidrs").value}]` : "";
    const ua = $("rw-uas").value ? ($("rw-ua-mode").value === "require"
      ? ` ${isEs() ? "si User-Agent NO está en" : "if User-Agent NOT in"} [${$("rw-uas").value}]`
      : ` ${isEs() ? "para User-Agent" : "for User-Agent"} [${$("rw-uas").value}]`) : "";
    const exts = getCheckedExtensions();
    const extTxt = exts.length ? ($("rw-ext-mode").value === "require"
      ? ` ${isEs() ? "si extensión NO está en" : "if ext NOT in"} [${exts.join(", ")}]`
      : ` ${isEs() ? "para extensiones" : "for ext"} [${exts.join(", ")}]`) : "";
    const rx = $("rw-regex").value ? ($("rw-regex-mode").value === "require"
      ? ` ${isEs() ? "si la ruta NO cumple" : "if key does NOT match"} ${$("rw-regex").value}`
      : ` ${isEs() ? "si la ruta cumple" : "matching"} ${$("rw-regex").value}`) : "";
    const owner = $("rw-owner").checked ? ` (${isEs() ? "incluyendo Root/Owner" : "including Root/Owner"})` : "";
    const label = isEs() ? "Vista previa de la regla:" : "Rule preview:";
    const onWord = isEs() ? "en" : "on";
    const forWord = isEs() ? "para" : "for";
    $("rw-live-preview").innerHTML = `<strong>${label}</strong> <span class="badge ${effect === "DENY" ? "sudo" : "standard-user"}">${escapeHTML(effect)}</span> [${escapeHTML(ops)}] ${onWord} <strong>${escapeHTML(bucket + prefix)}</strong> ${forWord} <strong>${escapeHTML(principal)}</strong>${escapeHTML(cidr)}${escapeHTML(ua)}${escapeHTML(extTxt)}${escapeHTML(rx)}${escapeHTML(owner)}`;
  }

  function setWizardStep(step) {
    state.rwWizardStep = Math.max(1, Math.min(4, step));
    document.querySelectorAll(".wizard-step").forEach((el) => {
      const s = Number(el.dataset.step);
      el.classList.toggle("active", s === state.rwWizardStep);
      el.classList.toggle("done", s < state.rwWizardStep);
    });
    for (let i = 1; i <= 4; i++) {
      $(`rw-wiz-pane-${i}`).classList.toggle("hidden", i !== state.rwWizardStep);
    }
    $("rw-wiz-prev").classList.toggle("hidden", state.rwWizardStep === 1);
    $("rw-wiz-next").classList.toggle("hidden", state.rwWizardStep === 4);
    $("rw-save-btn").classList.toggle("hidden", state.rwWizardStep !== 4);
    if (state.rwWizardStep === 4) updateRWPreview();
  }

  function closeRWWizard() {
    $("rw-wizard-modal").classList.add("hidden");
    state.editingRuleId = "";
    state.rwWizardStayInBucket = false;
  }

  async function openRWWizard(rule = null, opts = {}) {
    await populateBucketAndUserSelects();
    state.editingRuleId = (rule && rule.id) ? rule.id : "";
    state.rwWizardStayInBucket = Boolean(opts.stayInBucket);
    $("rw-wiz-title").textContent = state.editingRuleId ? t("wiz_title_edit") : t("wiz_title_new");

    $("rw-name").value = (rule && rule.name) || "";
    $("rw-effect").value = (rule && rule.effect) || "deny";
    const opsStr = (rule && Array.isArray(rule.operations) && rule.operations.length) ? rule.operations.join(",") : "write,delete";
    $("rw-op").value = Array.from($("rw-op").options).some((o) => o.value === opsStr) ? opsStr : "write,delete";
    $("rw-bucket").value = (rule && rule.bucket) || opts.defaultBucket || "*";
    $("rw-prefix").value = (rule && rule.prefix) || "";
    $("rw-principal-select").value = (rule && rule.principals && rule.principals[0]) || "*";
    $("rw-cidrs").value = (rule && Array.isArray(rule.sourceCidrs)) ? rule.sourceCidrs.join(", ") : "";
    $("rw-uas").value = (rule && Array.isArray(rule.userAgents)) ? rule.userAgents.join(", ") : "";
    $("rw-ua-mode").value = (rule && rule.userAgentMode) || "forbid";
    $("rw-regex").value = (rule && rule.keyRegex) || "";
    $("rw-regex-mode").value = (rule && rule.keyRegexMode) || "require";
    if ($("rw-regex-preset")) $("rw-regex-preset").value = "";
    $("rw-owner").checked = rule && rule.enforceOnOwner !== undefined ? Boolean(rule.enforceOnOwner) : true;
    $("rw-ext-mode").value = (rule && rule.extensionsMode) || "require";

    const extsSet = new Set((rule && Array.isArray(rule.allowedExtensions)) ? rule.allowedExtensions.map((x) => x.toLowerCase()) : []);
    document.querySelectorAll(".rw-cat-cb").forEach((cb) => {
      const catExts = (FILE_CATEGORIES[cb.value]?.exts || []);
      cb.checked = catExts.some((ex) => extsSet.has(ex));
    });
    renderExtensionBoxes(false);
    if (extsSet.size > 0) {
      document.querySelectorAll(".rw-ext-cb").forEach((cb) => {
        cb.checked = extsSet.has(cb.value);
      });
    }
    updateRWPreview();
    setWizardStep(opts.startStep || 1);
    $("rw-wizard-modal").classList.remove("hidden");
  }

  async function loadRWRules() {
    try {
      const data = await api("/api/v1/rwrules");
      const rules = data.rules || [];
      $("rw-tbody").innerHTML = rules.map((r) => `
        <tr>
          <td><strong>${escapeHTML(r.name)}</strong></td>
          <td class="small"><span class="badge ${r.effect === "deny" ? "sudo" : "standard-user"}">${escapeHTML((r.effect || "deny").toUpperCase())}</span> ${escapeHTML(describeRWRuleLocal(r))}</td>
          <td><span class="badge ${r.enabled ? "standard-user" : ""}">${escapeHTML(r.enabled ? t("status_active") : t("status_disabled"))}</span></td>
          <td class="actions">
            <button class="btn small-btn rw-edit" data-id="${escapeHTML(r.id)}">${escapeHTML(t("btn_edit"))}</button>
            <button class="btn small-btn rw-toggle" data-id="${escapeHTML(r.id)}">${escapeHTML(r.enabled ? t("btn_disable") : t("btn_enable"))}</button>
            <button class="btn danger small-btn rw-del" data-id="${escapeHTML(r.id)}">${escapeHTML(t("btn_delete"))}</button>
          </td>
        </tr>
      `).join("") || `<tr><td colspan="4" class="muted">${isEs() ? "No hay reglas R/W configuradas todavía." : "No custom R/W rules configured yet."}</td></tr>`;
      const byId = new Map(rules.map((r) => [r.id, r]));
      document.querySelectorAll(".rw-edit").forEach((b) => b.onclick = () => {
        const rule = byId.get(b.dataset.id);
        if (rule) openRWWizard(rule, { stayInBucket: false });
      });
      document.querySelectorAll(".rw-toggle").forEach((b) => b.onclick = async () => {
        const rule = byId.get(b.dataset.id);
        if (!rule) return;
        try {
          rule.enabled = !rule.enabled;
          await api("/api/v1/rwrules", { method: "POST", json: rule });
          showToast(rule.enabled ? t("status_active") : t("status_disabled"), "success");
          loadRWRules();
        } catch (e) { showToast(e.message, "error"); }
      });
      document.querySelectorAll(".rw-del").forEach((b) => b.onclick = async () => {
        if (!confirm(isEs() ? "¿Eliminar regla R/W?" : "Delete R/W rule?")) return;
        try {
          await api(`/api/v1/rwrules/${encodeURIComponent(b.dataset.id)}`, { method: "DELETE" });
          showToast(isEs() ? "Regla eliminada" : "Rule deleted", "success");
          loadRWRules();
        } catch (e) { showToast(e.message, "error"); }
      });
    } catch (e) { showToast(e.message, "error"); }
  }

  async function loadMonitoring() {
    try {
      const mon = await api("/api/v1/monitoring");
      $("mon-activity-tbody").innerHTML = (mon.consoleActivity || []).map((a) => `
        <tr>
          <td class="small">${escapeHTML(new Date(a.time).toLocaleString())}</td>
          <td><strong>${escapeHTML(a.username)}</strong></td>
          <td><span class="badge ${escapeHTML(a.role)}">${escapeHTML(a.role)}</span></td>
          <td class="mono">${escapeHTML(a.sourceIp)}</td>
          <td class="small">${escapeHTML(a.action)}${a.detail ? " — " + escapeHTML(a.detail) : ""}</td>
        </tr>
      `).join("") || `<tr><td colspan="5" class="muted">${isEs() ? "Sin actividad de consola registrada aún." : "No console activity recorded yet."}</td></tr>`;
      $("mon-logs-tbody").innerHTML = (mon.serverLogs || []).map((l) => {
        const dt = l.time ? new Date(l.time) : null;
        const localTime = dt && !isNaN(dt.getTime()) ? dt.toLocaleString() : (l.time || "");
        return `
        <tr>
          <td class="small">${escapeHTML(localTime)}</td>
          <td><span class="badge">${escapeHTML(l.level || "INFO")}</span></td>
          <td class="small">${escapeHTML(l.message || "")}</td>
        </tr>
      `;
      }).join("") || `<tr><td colspan="3" class="muted">${isEs() ? "No hay logs del servidor en búfer." : "No buffered server logs available."}</td></tr>`;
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

  if ($("add-bucket-rwrule-btn")) {
    $("add-bucket-rwrule-btn").onclick = () => {
      openRWWizard(null, { defaultBucket: state.currentBucket || "*", stayInBucket: true });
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

  if ($("rw-new-btn")) $("rw-new-btn").onclick = () => openRWWizard(null, { stayInBucket: false });
  if ($("rw-wiz-close")) $("rw-wiz-close").onclick = closeRWWizard;
  if ($("rw-wiz-cancel")) $("rw-wiz-cancel").onclick = closeRWWizard;
  if ($("rw-wiz-prev")) $("rw-wiz-prev").onclick = () => setWizardStep(state.rwWizardStep - 1);
  if ($("rw-wiz-next")) $("rw-wiz-next").onclick = () => setWizardStep(state.rwWizardStep + 1);
  document.querySelectorAll(".wizard-step").forEach((el) => {
    el.onclick = () => setWizardStep(Number(el.dataset.step));
  });
  if ($("rw-regex-preset")) {
    $("rw-regex-preset").onchange = () => {
      if ($("rw-regex-preset").value) {
        $("rw-regex").value = $("rw-regex-preset").value;
        $("rw-regex-mode").value = "require";
      }
      updateRWPreview();
    };
  }

  $("tpl-protect-folder").onclick = () => openRWWizard({
    name: isEs() ? "Proteger carpeta contra escritura" : "Protect folder from writes",
    effect: "deny",
    operations: ["write", "delete"],
    prefix: "dd/*",
    principals: ["*"],
    enforceOnOwner: true
  }, { startStep: 1 });
  $("tpl-folder-regex").onclick = () => openRWWizard({
    name: isEs() ? "Exigir carpeta 10 dígitos (535/536)" : "Require 10-digit 535/536 folder",
    effect: "deny",
    operations: ["write"],
    principals: ["*"],
    keyRegex: "^(535|536)[0-9]{7}(/|$)",
    keyRegexMode: "require",
    enforceOnOwner: true
  }, { startStep: 2 });
  $("tpl-block-ua").onclick = () => openRWWizard({
    name: isEs() ? "Bloquear User-Agents específicos" : "Block specific User-Agents",
    effect: "deny",
    operations: ["read", "write", "delete", "list"],
    prefix: "*",
    principals: ["*"],
    userAgents: ["curl", "python-requests"],
    userAgentMode: "forbid",
    enforceOnOwner: true
  }, { startStep: 3 });
  $("tpl-block-ip").onclick = () => openRWWizard({
    name: isEs() ? "Bloquear CIDR en bucket" : "Block CIDR on bucket",
    effect: "deny",
    operations: ["read", "write", "delete", "list"],
    prefix: "*",
    principals: ["*"],
    sourceCidrs: ["198.51.100.0/24"],
    enforceOnOwner: false
  }, { startStep: 3 });
  $("tpl-allow-read").onclick = () => openRWWizard({
    name: isEs() ? "Permitir solo lectura en prefijo" : "Allow read-only on prefix",
    effect: "allow",
    operations: ["read"],
    prefix: "public/*",
    principals: ["*"],
    enforceOnOwner: false
  }, { startStep: 1 });

  $("rw-save-btn").onclick = async () => {
    const ops = $("rw-op").value.split(",").filter(Boolean);
    const principal = $("rw-principal-select").value || "*";
    const cidrs = $("rw-cidrs").value.split(",").map((s) => s.trim()).filter(Boolean);
    const uas = $("rw-uas").value.split(",").map((s) => s.trim()).filter(Boolean);
    const exts = getCheckedExtensions();
    const stayInBucket = state.rwWizardStayInBucket;
    const payload = {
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
    };
    if (state.editingRuleId) payload.id = state.editingRuleId;
    try {
      await api("/api/v1/rwrules", { method: "POST", json: payload });
      showToast(isEs() ? "Regla R/W guardada" : "Custom R/W rule saved", "success");
      closeRWWizard();
      if (stayInBucket && state.currentBucket) {
        loadBucketInspector(state.currentBucket);
      } else {
        loadRWRules();
      }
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
