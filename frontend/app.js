const state = {
  captures: [],
  activeCaptureId: null,
  activeTab: "packets",
  packetPage: 0,
  packetLimit: 100,
  packetTotal: 0,
  selectedPacketId: null,
  selectedSessionId: null,
  selectedSessionFlowId: null,
  sessionPage: 0,
  sessionLimit: 50,
  sessionTotal: 0,
  timelineMetric: "sessions",
  timelineStyle: "bars",
  timelineBounding: "last",
  timelineData: null,
  displayFilter: "",
  startTime: null,
  endTime: null,
  streamFormat: "text",
  streamDir: "both",
  lastPayload: null,
  expandedSessionIds: new Set(),
  showConvGraph: true,
  filterHistory: JSON.parse(localStorage.getItem("pcap_filter_history") || "[]"),
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(isoStr) {
  if (!isoStr) return "";
  return isoStr.replace("T", " ").replace("+00:00", "").slice(0, 23);
}

function saveFilterHistory(expr) {
  if (!expr) return;
  state.filterHistory = [expr, ...state.filterHistory.filter((f) => f !== expr)].slice(0, 15);
  localStorage.setItem("pcap_filter_history", JSON.stringify(state.filterHistory));
  renderFilterHistory();
}

function renderFilterHistory() {
  const sel = $("filterHistorySelect");
  sel.innerHTML = '<option value="">History...</option>';
  for (const item of state.filterHistory) {
    const opt = document.createElement("option");
    opt.value = item;
    opt.textContent = item;
    sel.appendChild(opt);
  }
}

async function api(url, options = {}) {
  const res = await fetch(url, options);
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const data = await res.json();
      msg = data.detail || msg;
    } catch (_) {}
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return res.json();
}

async function loadCaptures() {
  state.captures = await api("/api/captures");
  const select = $("captureSelect");
  const prevVal = state.activeCaptureId ? String(state.activeCaptureId) : "";
  select.innerHTML = '<option value="">All Captures</option>';
  for (const cap of state.captures) {
    const opt = document.createElement("option");
    opt.value = String(cap.id);
    opt.textContent = `#${cap.id} ${cap.filename} (${cap.packet_count} pkts)`;
    select.appendChild(opt);
  }
  if (prevVal && state.captures.some((c) => String(c.id) === prevVal)) {
    select.value = prevVal;
  } else if (state.captures.length > 0 && state.activeCaptureId === null) {
    state.activeCaptureId = state.captures[0].id;
    select.value = String(state.activeCaptureId);
  }
  renderCapturesTable();
}

function renderCapturesTable() {
  const tbody = $("capturesTableBody");
  if (!state.captures.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No captures uploaded yet.</td></tr>';
    return;
  }
  tbody.innerHTML = state.captures
    .map(
      (c) => `
    <tr>
      <td>${c.id}</td>
      <td>${escapeHtml(c.filename)}</td>
      <td>${escapeHtml(c.file_format.toUpperCase())}</td>
      <td>${formatBytes(c.file_size)}</td>
      <td>${c.packet_count}</td>
      <td>${c.session_count}</td>
      <td>${escapeHtml(c.status)}${c.status === "ingesting" ? ` (${c.processed_packets})` : ""}</td>
      <td>${formatTime(c.created_at)}</td>
      <td>
        <button class="btn btn-sm" onclick="selectCapture(${c.id})">Inspect</button>
        <button class="btn btn-sm" onclick="reingestCapture(${c.id})">Re-ingest</button>
        <button class="btn btn-sm btn-danger" onclick="deleteCapture(${c.id})">Delete</button>
      </td>
    </tr>`
    )
    .join("");
}

window.selectCapture = function (id) {
  state.activeCaptureId = id;
  $("captureSelect").value = String(id);
  state.packetPage = 0;
  state.startTime = null;
  state.endTime = null;
  updateTimeBadge();
  switchTab("packets");
  refreshActiveTab();
};

window.reingestCapture = async function (id) {
  await api(`/api/captures/${id}/ingest?background=true`, { method: "POST" });
  await pollCaptureUntilDone(id);
  await loadCaptures();
  refreshActiveTab();
};

window.deleteCapture = async function (id) {
  await api(`/api/captures/${id}`, { method: "DELETE" });
  if (state.activeCaptureId === id) state.activeCaptureId = null;
  await loadCaptures();
  refreshActiveTab();
};

async function pollCaptureUntilDone(captureId) {
  const badge = $("ingestStatusBadge");
  badge.hidden = false;
  while (true) {
    const cap = await api(`/api/captures/${captureId}`);
    badge.textContent = cap.status === "ingesting" ? `Ingesting (${cap.processed_packets} pkts)...` : cap.status;
    if (cap.status === "completed" || cap.status === "failed") {
      setTimeout(() => { badge.hidden = true; }, 1200);
      break;
    }
    await new Promise((r) => setTimeout(r, 400));
  }
}

async function uploadFile(file) {
  const form = new FormData();
  form.append("file", file);
  const created = await api("/api/captures?auto_ingest=true&background=true", {
    method: "POST",
    body: form,
  });
  state.activeCaptureId = created.id;
  state.packetPage = 0;
  await pollCaptureUntilDone(created.id);
  await loadCaptures();
  $("captureSelect").value = String(created.id);
  switchTab("packets");
  await refreshActiveTab();
}

function buildPacketParams(includePaging = true) {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  if (state.displayFilter) params.set("filter", state.displayFilter);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);
  if (includePaging) {
    params.set("limit", String(state.packetLimit));
    params.set("offset", String(state.packetPage * state.packetLimit));
  }
  return params;
}

function updateTimeBadge() {
  const badge = $("timeWindowBadge");
  if (state.startTime && state.endTime) {
    badge.hidden = false;
    badge.innerHTML = `Time window active <span style="cursor:pointer;margin-left:4px;" onclick="clearTimeWindow()">&times;</span>`;
  } else {
    badge.hidden = true;
  }
}

window.clearTimeWindow = function () {
  state.startTime = null;
  state.endTime = null;
  updateTimeBadge();
  state.packetPage = 0;
  loadPackets();
};

async function loadPackets() {
  $("filterError").textContent = "";
  const params = buildPacketParams(true);

  try {
    const data = await api(`/api/packets?${params.toString()}`);
    state.packetTotal = data.total;
    $("packetCountLabel").textContent = `${data.total} packets`;
    const totalPages = Math.max(1, Math.ceil(data.total / state.packetLimit));
    $("pktPageLabel").textContent = `Page ${state.packetPage + 1} / ${totalPages}`;
    $("pktPrevBtn").disabled = state.packetPage <= 0;
    $("pktNextBtn").disabled = state.packetPage + 1 >= totalPages;

    const tbody = $("packetTableBody");
    if (!data.items.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No matching packets.</td></tr>';
      return;
    }

    tbody.innerHTML = data.items
      .map((p) => {
        const src = p.src_port ? `${p.src_ip}:${p.src_port}` : p.src_ip || "-";
        const dst = p.dst_port ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip || "-";
        const sel = p.id === state.selectedPacketId ? "selected" : "";
        return `
        <tr class="${sel}" data-packet-id="${p.id}">
          <td>${p.capture_index}</td>
          <td>${formatTime(p.timestamp)}</td>
          <td>${escapeHtml(src)}</td>
          <td>${escapeHtml(dst)}</td>
          <td><span class="proto-badge proto-${escapeHtml(p.protocol)}">${escapeHtml(p.protocol)}</span></td>
          <td>${p.packet_length}</td>
          <td>${escapeHtml(p.info || "")}</td>
        </tr>`;
      })
      .join("");

    tbody.querySelectorAll("tr[data-packet-id]").forEach((row) => {
      row.addEventListener("click", () => {
        selectPacket(Number(row.dataset.packetId));
      });
    });
  } catch (err) {
    $("filterError").textContent = err.message;
  }
}

function highlightHexRange(offset, length) {
  document.querySelectorAll(".hex-byte.highlight, .ascii-char.highlight").forEach((el) => {
    el.classList.remove("highlight");
  });
  if (!length || offset === undefined || offset === null) return;
  let firstEl = null;
  for (let i = offset; i < offset + length; i++) {
    const bEl = document.querySelector(`.hex-byte[data-byte-idx="${i}"]`);
    const aEl = document.querySelector(`.ascii-char[data-byte-idx="${i}"]`);
    if (bEl) {
      bEl.classList.add("highlight");
      if (!firstEl) firstEl = bEl;
    }
    if (aEl) aEl.classList.add("highlight");
  }
  if (firstEl) firstEl.scrollIntoView({ block: "nearest" });
}

async function selectPacket(packetId) {
  state.selectedPacketId = packetId;
  document.querySelectorAll("#packetTableBody tr").forEach((r) => {
    r.classList.toggle("selected", Number(r.dataset.packetId) === packetId);
  });

  const detail = await api(`/api/packets/${packetId}`);
  let noteData = { note: "", bookmarked: false };
  try {
    const notes = await api(`/api/notes?target_type=packet&target_id=${packetId}`);
    if (notes.length) noteData = notes[0];
  } catch (_) {}

  $("selectedPacketBadge").textContent = `Frame #${detail.capture_index} (${detail.protocol}, ${detail.packet_length} B)`;
  $("hexLengthLabel").textContent = `${detail.raw_length} bytes`;

  const noteBarHtml = `
    <div style="display:flex; gap:6px; align-items:center; margin-bottom:8px; padding-bottom:8px; border-bottom:1px solid var(--border);">
      <button class="btn btn-sm" id="pktBookmarkBtn" title="Bookmark Packet">${noteData.bookmarked ? "★ Bookmarked" : "☆ Bookmark"}</button>
      <input type="text" id="pktNoteInput" value="${escapeHtml(noteData.note)}" placeholder="Add analyst note for this packet..." style="flex:1;" />
      <button class="btn btn-sm btn-accent" id="pktSaveNoteBtn">Save</button>
    </div>`;

  const tree = $("packetDetailTree");
  tree.innerHTML = noteBarHtml + detail.layers
    .map(
      (layer, idx) => `
    <details class="layer-node" ${idx >= 2 ? "open" : ""}>
      <summary class="layer-summary" data-offset="${layer.offset ?? 0}" data-length="${layer.length ?? 0}">
        <span>${escapeHtml(layer.name)}</span>
        <span class="muted">${escapeHtml(layer.summary)}</span>
      </summary>
      <div class="layer-fields">
        ${layer.fields
          .map(
            (f) => `
          <div class="field-row" data-offset="${f.offset ?? 0}" data-length="${f.length ?? 0}">
            <div class="layer-key">${escapeHtml(f.key)}</div>
            <div class="layer-val">${escapeHtml(f.value)}</div>
          </div>`
          )
          .join("")}
      </div>
    </details>`
    )
    .join("");

  tree.querySelectorAll("[data-offset]").forEach((el) => {
    el.addEventListener("click", () => {
      highlightHexRange(Number(el.dataset.offset), Number(el.dataset.length));
    });
  });

  let pktBookmarked = noteData.bookmarked;
  $("pktBookmarkBtn").addEventListener("click", async () => {
    pktBookmarked = !pktBookmarked;
    $("pktBookmarkBtn").textContent = pktBookmarked ? "★ Bookmarked" : "☆ Bookmark";
    await api("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_type: "packet", target_id: packetId, note: $("pktNoteInput").value, bookmarked: pktBookmarked }),
    });
  });
  $("pktSaveNoteBtn").addEventListener("click", async () => {
    await api("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target_type: "packet", target_id: packetId, note: $("pktNoteInput").value, bookmarked: pktBookmarked }),
    });
  });

  const hexView = $("packetHexView");
  hexView.innerHTML = detail.hex_dump
    .map((line) => {
      const base = line.raw_offset ?? parseInt(line.offset, 16);
      const byteSpans = (line.bytes || line.hex.split(" "))
        .map((hx, idx) => `<span class="hex-byte" data-byte-idx="${base + idx}">${hx}</span>`)
        .join(" ");
      const asciiSpans = Array.from(line.ascii)
        .map((ch, idx) => `<span class="ascii-char" data-byte-idx="${base + idx}">${escapeHtml(ch)}</span>`)
        .join("");
      return `
      <div class="hex-line">
        <span class="hex-offset">${line.offset}</span>
        <span class="hex-bytes">${byteSpans}</span>
        <span class="hex-ascii">${asciiSpans}</span>
      </div>`;
    })
    .join("");
}

function formatDurationHMS(seconds) {
  const s = Math.max(0, Math.floor(seconds || 0));
  const h = String(Math.floor(s / 3600)).padStart(2, "0");
  const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
  const sec = String(s % 60).padStart(2, "0");
  return `${h}:${m}:${sec}`;
}

function formatAxisTime(epochSec) {
  const d = new Date(epochSec * 1000);
  return d.toISOString().replace("T", " ").slice(5, 19);
}

async function loadTimeline() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("sessionSearchInput").value.trim();
  if (q) params.set("q", q);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);
  params.set("metric", state.timelineMetric);
  params.set("bounding", state.timelineBounding);
  params.set("buckets", "80");

  const data = await api(`/api/timeline?${params.toString()}`);
  state.timelineData = data;

  $("tlDurationLabel").textContent = formatDurationHMS(data.duration_sec);
  $("tlIntervalLabel").textContent = data.interval_sec ? `${data.interval_sec.toFixed(2)}s` : "Auto";
  if (data.start_time && !$("tlStartInput").matches(":focus")) {
    $("tlStartInput").value = formatTime(data.start_time);
  }
  if (data.end_time && !$("tlEndInput").matches(":focus")) {
    $("tlEndInput").value = formatTime(data.end_time);
  }

  drawTimelineCanvas();
}

function drawTimelineCanvas(dragRange = null) {
  const canvas = $("arkimeTimelineCanvas");
  if (!canvas) return;
  const wrap = canvas.parentElement;
  const width = Math.max(300, wrap.clientWidth);
  const height = 125;
  canvas.width = width;
  canvas.height = height;

  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, width, height);

  const padL = 42;
  const padR = 12;
  const padT = 8;
  const padB = 22;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;

  const data = state.timelineData;
  const buckets = data?.buckets || [];
  const maxVal = Math.max(1, ...buckets.map((b) => b.value));

  // Gridlines + Y-axis labels
  ctx.strokeStyle = "#21262d";
  ctx.lineWidth = 1;
  ctx.fillStyle = "#8b949e";
  ctx.font = "10px Consolas, monospace";
  ctx.textAlign = "right";
  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(width - padR, y);
    ctx.stroke();
    const labelVal = Math.round(maxVal * (1 - i / 4));
    ctx.fillText(String(labelVal), padL - 5, y + 3);
  }

  if (!buckets.length) {
    ctx.fillStyle = "#8b949e";
    ctx.textAlign = "center";
    ctx.fillText("No timeline data", padL + plotW / 2, padT + plotH / 2);
    return;
  }

  const barW = plotW / buckets.length;

  // Draw Bars or Lines
  if (state.timelineStyle === "bars") {
    ctx.fillStyle = "#0ea5e9";
    for (let i = 0; i < buckets.length; i++) {
      const h = (buckets[i].value / maxVal) * plotH;
      if (h > 0) {
        const x = padL + i * barW;
        const y = padT + plotH - h;
        ctx.fillRect(x + 0.5, y, Math.max(1.5, barW - 1.5), h);
      }
    }
  } else {
    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 2;
    ctx.beginPath();
    for (let i = 0; i < buckets.length; i++) {
      const x = padL + (i + 0.5) * barW;
      const y = padT + plotH - (buckets[i].value / maxVal) * plotH;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
  }

  // X-axis time ticks
  ctx.fillStyle = "#8b949e";
  ctx.textAlign = "center";
  const tickStep = Math.max(1, Math.floor(buckets.length / 6));
  for (let i = 0; i < buckets.length; i += tickStep) {
    const x = padL + (i + 0.5) * barW;
    ctx.fillText(formatAxisTime(buckets[i].start), x, height - 6);
  }

  // Drag-selection highlight
  if (dragRange) {
    const x1 = Math.max(padL, Math.min(dragRange.x1, dragRange.x2));
    const x2 = Math.min(width - padR, Math.max(dragRange.x1, dragRange.x2));
    ctx.fillStyle = "rgba(56, 189, 248, 0.22)";
    ctx.fillRect(x1, padT, x2 - x1, plotH);
    ctx.strokeStyle = "#38bdf8";
    ctx.strokeRect(x1, padT, x2 - x1, plotH);
  }
}

async function loadSessions() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("sessionSearchInput").value.trim();
  if (q) params.set("q", q);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);
  params.set("sort_by", $("sessionSortSelect").value);
  params.set("limit", String(state.sessionLimit));
  params.set("offset", String(state.sessionPage * state.sessionLimit));

  const [data] = await Promise.all([
    api(`/api/sessions?${params.toString()}`),
    loadTimeline(),
  ]);

  state.sessionTotal = data.total;
  const startEntry = data.total === 0 ? 0 : state.sessionPage * state.sessionLimit + 1;
  const endEntry = Math.min(data.total, (state.sessionPage + 1) * state.sessionLimit);
  $("sessionCountLabel").textContent = `Showing ${startEntry} - ${endEntry} of ${data.total} entries`;
  const totalPages = Math.max(1, Math.ceil(data.total / state.sessionLimit));
  $("sessPageLabel").textContent = `Page ${state.sessionPage + 1} / ${totalPages}`;
  $("sessPrevBtn").disabled = state.sessionPage <= 0;
  $("sessNextBtn").disabled = state.sessionPage + 1 >= totalPages;

  const tbody = $("sessionTableBody");
  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="12" class="empty-state">No sessions found.</td></tr>';
    return;
  }

  const renderTagPill = (t) => {
    const alertTags = new Set([
      "port-scan", "high-entropy-dns", "non-standard-port", "tcp-reset",
      "metasploit-port", "ics-write", "beaconing-suspect", "exfil-suspect", "ioc-match",
    ]);
    const cls = alertTags.has(t) || t.startsWith("rule:")
      ? "tag-alert"
      : t.startsWith("external")
      ? "tag-ext"
      : "";
    return `<span class="tag-pill ${cls}">${escapeHtml(t)}</span>`;
  };

  tbody.innerHTML = data.items
    .map((s) => {
      const protos = [s.protocol?.toLowerCase(), s.service && s.service !== s.protocol ? s.service.toLowerCase() : null]
        .filter(Boolean)
        .join(" ");
      const infoTags = [];
      const meta = s.metadata_json || {};
      if (meta.http_uris) infoTags.push(`<span class="arkime-info-tag">URI</span>${escapeHtml(meta.http_uris[0])}`);
      if (meta.dns_queries) infoTags.push(`<span class="arkime-info-tag">DNS</span>${escapeHtml(meta.dns_queries.join(", "))}`);
      if (meta.tls_snis) infoTags.push(`<span class="arkime-info-tag">SNI</span>${escapeHtml(meta.tls_snis.join(", "))}`);
      const tagsHtml = (meta.tags || []).slice(0, 3).map(renderTagPill).join("");
      const isExpanded = state.expandedSessionIds.has(s.id);
      const sel = s.id === state.selectedSessionId ? "selected" : "";

      let accordionHtml = "";
      if (isExpanded) {
        const spiEntries = [
          ["Flow ID", s.flow_id, null],
          ["TCP State", s.tcp_state || "-", null],
          ["Tags", (meta.tags || []).join(", ") || "-", null],
          ["Src Scope", meta.src_scope || "-", null],
          ["Dst Scope", meta.dst_scope || "-", null],
          ["HTTP Hosts", (meta.http_hosts || []).join(", "), meta.http_hosts?.[0]],
          ["HTTP URIs", (meta.http_uris || []).join(", "), meta.http_uris?.[0]],
          ["User-Agents", (meta.http_user_agents || []).join(", "), meta.http_user_agents?.[0]],
          ["TLS SNI", (meta.tls_snis || []).join(", "), meta.tls_snis?.[0]],
          ["TLS JA3", (meta.tls_ja3 || []).join(", "), meta.tls_ja3?.[0]],
          ["TLS JA3S", (meta.tls_ja3s || []).join(", "), meta.tls_ja3s?.[0]],
          ["TLS Cert Subject", (meta.tls_cert_subjects || []).join(", "), meta.tls_cert_subjects?.[0]],
          ["DNS Queries", (meta.dns_queries || []).join(", "), meta.dns_queries?.[0]],
        ].filter(([, val]) => val && val !== "-");

        accordionHtml = `
        <tr class="spi-accordion-row">
          <td colspan="12">
            <div class="spi-kv-grid">
              ${spiEntries
                .map(
                  ([k, v, filterVal]) => `
                <div class="spi-kv-item">
                  <div class="spi-kv-key">${escapeHtml(k)}</div>
                  <div class="spi-kv-val">
                    ${escapeHtml(v)}
                    ${filterVal ? `<button class="spi-filter-btn" onclick="event.stopPropagation(); applySessionQuickFilter('${escapeHtml(filterVal)}')">+</button>` : ""}
                  </div>
                </div>`
                )
                .join("")}
            </div>
          </td>
        </tr>`;
      }

      return `
      <tr class="${sel}" data-session-id="${s.id}" data-flow-id="${escapeHtml(s.flow_id)}">
        <td><button class="arkime-plus-btn" data-toggle-spi="${s.id}" title="Expand SPI Fields">${isExpanded ? "&minus;" : "+"}</button></td>
        <td><span class="proto-badge proto-${escapeHtml(s.service || s.protocol)}">${escapeHtml(protos)}</span></td>
        <td>${formatTime(s.first_seen)}</td>
        <td>${formatTime(s.last_seen)}</td>
        <td>${escapeHtml(s.src_ip || "-")}</td>
        <td>${s.src_port ?? "-"}</td>
        <td>${escapeHtml(s.dst_ip || "-")}</td>
        <td>${s.dst_port ?? "-"}</td>
        <td>${s.packet_count}</td>
        <td>${formatBytes(s.byte_count)}</td>
        <td>${tagsHtml}</td>
        <td>${infoTags.join(" ")}</td>
      </tr>${accordionHtml}`;
    })
    .join("");

  tbody.querySelectorAll("button[data-toggle-spi]").forEach((btn) => {
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const sid = Number(btn.dataset.toggleSpi);
      if (state.expandedSessionIds.has(sid)) state.expandedSessionIds.delete(sid);
      else state.expandedSessionIds.add(sid);
      loadSessions();
    });
  });

  tbody.querySelectorAll("tr[data-session-id]").forEach((row) => {
    row.addEventListener("click", () => {
      selectSession(Number(row.dataset.sessionId), row.dataset.flowId);
    });
  });
}

window.applySessionQuickFilter = function (val) {
  $("sessionSearchInput").value = val;
  state.sessionPage = 0;
  switchTab("sessions");
  loadSessions();
};

function renderStreamChunks() {
  const payload = state.lastPayload;
  if (!payload) return "";
  const filtered = payload.chunks.filter((c) => state.streamDir === "both" || c.direction === state.streamDir);
  if (!filtered.length) return '<div class="empty-state">No payload chunks match the selected direction.</div>';
  return filtered
    .map(
      (ch) => `
    <div class="stream-chunk stream-${ch.direction}">
      <div class="stream-chunk-hdr">
        <span>${ch.direction.toUpperCase()} (${escapeHtml(ch.src)} &rarr; ${escapeHtml(ch.dst)})</span>
        <span>Frame #${ch.capture_index} &middot; ${ch.length} B${ch.gap_before ? ` &middot; GAP ${ch.gap_before} B` : ""}</span>
      </div>
      <pre>${escapeHtml(state.streamFormat === "hex" ? ch.hex.match(/.{1,2}/g)?.join(" ") || ch.hex : ch.text)}</pre>
    </div>`
    )
    .join("");
}

window.setStreamFormat = function (fmt) {
  state.streamFormat = fmt;
  $("streamChunksContainer").innerHTML = renderStreamChunks();
};

window.setStreamDir = function (dir) {
  state.streamDir = dir;
  $("streamChunksContainer").innerHTML = renderStreamChunks();
};

async function selectSession(sessionId, flowId) {
  state.selectedSessionId = sessionId;
  state.selectedSessionFlowId = flowId;
  $("filterByFlowBtn").disabled = false;
  $("exportSessionPcapBtn").disabled = false;

  document.querySelectorAll("#sessionTableBody tr").forEach((r) => {
    r.classList.toggle("selected", Number(r.dataset.sessionId) === sessionId);
  });

  const [sess, payload, artifacts] = await Promise.all([
    api(`/api/sessions/${sessionId}`),
    api(`/api/sessions/${sessionId}/payload`),
    api(`/api/sessions/${sessionId}/artifacts`),
  ]);
  state.lastPayload = payload;

  const artifactsHtml = artifacts.count
    ? `<div style="margin-bottom:10px;">
        <div style="font-weight:600; font-size:12px; margin-bottom:6px;">Carved HTTP Artifacts (${artifacts.count})</div>
        ${artifacts.items
          .map(
            (a) => `
          <div class="artifact-card">
            <div><strong>${escapeHtml(a.filename)}</strong> (${escapeHtml(a.content_type)}, ${formatBytes(a.size)})</div>
            <div class="muted">SHA256: ${escapeHtml(a.sha256)}</div>
            <div class="muted">MD5: ${escapeHtml(a.md5)}</div>
            <div style="margin-top:4px;">
              <a class="btn btn-sm" href="/api/sessions/${sessionId}/artifacts/${a.index}/download">Download</a>
            </div>
          </div>`
          )
          .join("")}
      </div>`
    : "";

  const body = $("sessionInspectorBody");
  body.innerHTML = `
    <div style="margin-bottom: 10px; font-family: var(--mono); font-size: 11.5px;">
      <div><strong>Flow:</strong> ${escapeHtml(sess.flow_id)}</div>
      <div><strong>Client &rarr; Server:</strong> ${sess.client_packets} pkts / ${formatBytes(sess.client_bytes)}</div>
      <div><strong>Server &rarr; Client:</strong> ${sess.server_packets} pkts / ${formatBytes(sess.server_bytes)}</div>
      <div><strong>TCP Reassembly:</strong> ${payload.retransmissions} retransmissions, ${payload.gaps} gaps</div>
    </div>
    ${artifactsHtml}
    <div class="stream-controls">
      <button class="btn btn-sm" onclick="setStreamFormat('text')">Text</button>
      <button class="btn btn-sm" onclick="setStreamFormat('hex')">Hex</button>
      <span class="muted">|</span>
      <button class="btn btn-sm" onclick="setStreamDir('both')">Both</button>
      <button class="btn btn-sm" onclick="setStreamDir('client')">Client Only</button>
      <button class="btn btn-sm" onclick="setStreamDir('server')">Server Only</button>
    </div>
    <div id="streamChunksContainer">${renderStreamChunks()}</div>
  `;
}

const SPIGRAPH_COLORS = ["#38bdf8", "#3fb950", "#f59e0b", "#a371f7", "#f85149", "#f778ba"];

function drawSPIGraph(graphData) {
  const canvas = $("spiGraphCanvas");
  const legend = $("spiGraphLegend");
  if (!canvas) return;
  const width = Math.max(300, canvas.parentElement.clientWidth - 20);
  const height = 115;
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, width, height);

  const buckets = graphData.buckets || [];
  const series = graphData.series || [];
  if (!buckets.length || !series.length) {
    legend.innerHTML = "";
    ctx.fillStyle = "#8b949e";
    ctx.textAlign = "center";
    ctx.fillText("No SPIGraph data", width / 2, height / 2);
    return;
  }

  legend.innerHTML = series
    .map((s, idx) => `<span style="color:${SPIGRAPH_COLORS[idx % SPIGRAPH_COLORS.length]};">&#9632; ${escapeHtml(s.name)} (${s.total})</span>`)
    .join("");

  const padL = 36;
  const padR = 10;
  const padT = 8;
  const padB = 18;
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const barW = plotW / buckets.length;

  const colTotals = buckets.map((_, bi) => series.reduce((sum, s) => sum + (s.counts[bi] || 0), 0));
  const maxTotal = Math.max(1, ...colTotals);

  for (let bi = 0; bi < buckets.length; bi++) {
    let yCursor = padT + plotH;
    const x = padL + bi * barW;
    for (let si = 0; si < series.length; si++) {
      const val = series[si].counts[bi] || 0;
      if (!val) continue;
      const h = (val / maxTotal) * plotH;
      yCursor -= h;
      ctx.fillStyle = SPIGRAPH_COLORS[si % SPIGRAPH_COLORS.length];
      ctx.fillRect(x + 1, yCursor, Math.max(2, barW - 2), h);
    }
  }
}

async function loadSPIView() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("spiSearchInput").value.trim();
  if (q) params.set("q", q);
  if (state.startTime) params.set("start_time", state.startTime);
  if (state.endTime) params.set("end_time", state.endTime);

  const graphParams = new URLSearchParams(params);
  graphParams.set("field", $("spiGraphFieldSelect").value);

  const [data, graphData] = await Promise.all([
    api(`/api/spiview?${params.toString()}`),
    api(`/api/spiview/graph?${graphParams.toString()}`),
  ]);
  drawSPIGraph(graphData);
  $("spiSessionCount").textContent = `${data.session_count} sessions`;
  const grid = $("spiViewGrid");
  const entries = Object.entries(data.fields || {});
  if (!entries.length) {
    grid.innerHTML = '<div class="empty-state">No SPI fields found for the current filter.</div>';
    return;
  }

  grid.innerHTML = entries
    .map(
      ([fname, vals]) => `
    <div class="spi-card">
      <h4>${escapeHtml(fname)}</h4>
      <div class="spi-card-list">
        ${vals
          .map(
            (v) => `
          <div class="spi-card-row" onclick="applySessionQuickFilter('${escapeHtml(v.value)}')">
            <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(v.value)}</span>
            <span class="muted">${v.count}</span>
          </div>`
          )
          .join("")}
      </div>
    </div>`
    )
    .join("");
}

let graphAnimId = null;
function isInternalIp(ip) {
  return /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fe80:)/.test(ip || "");
}

function renderConnectionsGraph(conversations) {
  const canvas = $("connectionsGraphCanvas");
  if (!canvas || !state.showConvGraph) return;
  if (graphAnimId) cancelAnimationFrame(graphAnimId);

  const width = Math.max(320, canvas.parentElement.clientWidth);
  const height = 230;
  canvas.width = width;
  canvas.height = height;

  const topConvs = conversations.slice(0, 35);
  const nodeMap = new Map();
  topConvs.forEach((c) => {
    if (!nodeMap.has(c.ip_a)) nodeMap.set(c.ip_a, { id: c.ip_a, bytes: 0, internal: isInternalIp(c.ip_a) });
    if (!nodeMap.has(c.ip_b)) nodeMap.set(c.ip_b, { id: c.ip_b, bytes: 0, internal: isInternalIp(c.ip_b) });
    nodeMap.get(c.ip_a).bytes += c.byte_count;
    nodeMap.get(c.ip_b).bytes += c.byte_count;
  });

  const nodes = Array.from(nodeMap.values()).map((n, idx, arr) => {
    const angle = (idx / Math.max(1, arr.length)) * Math.PI * 2;
    const rad = Math.min(width, height) * 0.34;
    return {
      ...n,
      x: width / 2 + Math.cos(angle) * rad,
      y: height / 2 + Math.sin(angle) * rad,
      vx: 0,
      vy: 0,
      r: Math.max(6, Math.min(16, 5 + Math.log10(Math.max(10, n.bytes)) * 2)),
    };
  });

  const idxById = new Map(nodes.map((n, i) => [n.id, i]));
  const edges = topConvs
    .map((c) => ({ a: idxById.get(c.ip_a), b: idxById.get(c.ip_b), bytes: c.byte_count, pkts: c.packet_count }))
    .filter((e) => e.a !== undefined && e.b !== undefined);
  const maxEdgeBytes = Math.max(1, ...edges.map((e) => e.bytes));

  $("convGraphStatus").textContent = `${nodes.length} nodes, ${edges.length} links`;

  let draggedNode = null;
  let hoveredNode = null;

  function stepPhysics() {
    for (let i = 0; i < nodes.length; i++) {
      for (let j = i + 1; j < nodes.length; j++) {
        const dx = nodes[j].x - nodes[i].x || 0.1;
        const dy = nodes[j].y - nodes[i].y || 0.1;
        const distSq = Math.max(120, dx * dx + dy * dy);
        const force = 1800 / distSq;
        const d = Math.sqrt(distSq);
        nodes[i].vx -= (dx / d) * force;
        nodes[i].vy -= (dy / d) * force;
        nodes[j].vx += (dx / d) * force;
        nodes[j].vy += (dy / d) * force;
      }
    }
    for (const e of edges) {
      const na = nodes[e.a];
      const nb = nodes[e.b];
      const dx = nb.x - na.x;
      const dy = nb.y - na.y;
      const d = Math.max(1, Math.sqrt(dx * dx + dy * dy));
      const pull = (d - 85) * 0.015;
      na.vx += (dx / d) * pull;
      na.vy += (dy / d) * pull;
      nb.vx -= (dx / d) * pull;
      nb.vy -= (dy / d) * pull;
    }
    for (const n of nodes) {
      if (n === draggedNode) continue;
      n.vx = (n.vx + (width / 2 - n.x) * 0.004) * 0.82;
      n.vy = (n.vy + (height / 2 - n.y) * 0.004) * 0.82;
      n.x = Math.max(24, Math.min(width - 24, n.x + n.vx));
      n.y = Math.max(20, Math.min(height - 20, n.y + n.vy));
    }
  }

  function draw() {
    stepPhysics();
    const ctx = canvas.getContext("2d");
    ctx.clearRect(0, 0, width, height);

    for (const e of edges) {
      const na = nodes[e.a];
      const nb = nodes[e.b];
      ctx.strokeStyle = "rgba(88, 166, 255, 0.38)";
      ctx.lineWidth = Math.max(1, (e.bytes / maxEdgeBytes) * 5);
      ctx.beginPath();
      ctx.moveTo(na.x, na.y);
      ctx.lineTo(nb.x, nb.y);
      ctx.stroke();
    }

    ctx.font = "10.5px Consolas, monospace";
    for (const n of nodes) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
      ctx.fillStyle = n.internal ? "#3fb950" : "#f59e0b";
      ctx.fill();
      ctx.strokeStyle = n === hoveredNode ? "#ffffff" : "#0d1117";
      ctx.lineWidth = 2;
      ctx.stroke();

      ctx.fillStyle = "#e6edf3";
      ctx.textAlign = "center";
      ctx.fillText(n.id, n.x, n.y - n.r - 4);
    }

    graphAnimId = requestAnimationFrame(draw);
  }

  canvas.onmousedown = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    draggedNode = nodes.find((n) => Math.hypot(n.x - mx, n.y - my) <= n.r + 4) || null;
  };
  canvas.onmousemove = (ev) => {
    const rect = canvas.getBoundingClientRect();
    const mx = ev.clientX - rect.left;
    const my = ev.clientY - rect.top;
    if (draggedNode) {
      draggedNode.x = mx;
      draggedNode.y = my;
    } else {
      hoveredNode = nodes.find((n) => Math.hypot(n.x - mx, n.y - my) <= n.r + 4) || null;
      canvas.style.cursor = hoveredNode ? "pointer" : "grab";
    }
  };
  canvas.onmouseup = () => {
    if (draggedNode && hoveredNode === draggedNode) {
      $("convSearchInput").value = draggedNode.id;
      loadConversations();
    }
    draggedNode = null;
  };

  draw();
}

async function loadConversations() {
  const params = new URLSearchParams();
  if (state.activeCaptureId) params.set("capture_id", String(state.activeCaptureId));
  const q = $("convSearchInput").value.trim();
  if (q) params.set("q", q);
  params.set("sort_by", $("convSortSelect").value);
  params.set("limit", "200");

  const data = await api(`/api/conversations?${params.toString()}`);
  $("convCountLabel").textContent = `${data.total} conversations`;
  renderConnectionsGraph(data.items);
  const tbody = $("convTableBody");
  if (!data.items.length) {
    tbody.innerHTML = '<tr><td colspan="11" class="empty-state">No conversations found.</td></tr>';
    return;
  }

  tbody.innerHTML = data.items
    .map((c) => {
      const totalB = Math.max(1, c.byte_count);
      const pctA = Math.round((c.a_to_b_bytes / totalB) * 100);
      const pctB = 100 - pctA;
      return `
      <tr>
        <td>${escapeHtml(c.ip_a)}</td>
        <td>${escapeHtml(c.ip_b)}</td>
        <td>${c.session_count}</td>
        <td>${c.packet_count}</td>
        <td>${formatBytes(c.byte_count)}</td>
        <td>${c.a_to_b_packets} pkts / ${formatBytes(c.a_to_b_bytes)}</td>
        <td>${c.b_to_a_packets} pkts / ${formatBytes(c.b_to_a_bytes)}</td>
        <td>
          <div class="ratio-bar" title="A->B ${pctA}% | B->A ${pctB}%">
            <div class="ratio-a" style="width:${pctA}%"></div>
            <div class="ratio-b" style="width:${pctB}%"></div>
          </div>
        </td>
        <td>${c.protocols.map((p) => `<span class="proto-badge proto-${escapeHtml(p)}">${escapeHtml(p)}</span>`).join(" ")}</td>
        <td>${c.duration.toFixed(3)}s</td>
        <td>
          <button class="btn btn-sm" onclick="filterConversationPackets('${escapeHtml(c.ip_a)}', '${escapeHtml(c.ip_b)}')">Packets</button>
          <button class="btn btn-sm" onclick="filterConversationSessions('${escapeHtml(c.ip_a)}')">Sessions</button>
        </td>
      </tr>`;
    })
    .join("");
}

window.filterConversationPackets = function (ipA, ipB) {
  state.displayFilter = `(ip.src == ${ipA} && ip.dst == ${ipB}) || (ip.src == ${ipB} && ip.dst == ${ipA})`;
  $("displayFilterInput").value = state.displayFilter;
  saveFilterHistory(state.displayFilter);
  state.packetPage = 0;
  switchTab("packets");
  loadPackets();
};

window.filterConversationSessions = function (ipA) {
  $("sessionSearchInput").value = ipA;
  state.sessionPage = 0;
  switchTab("sessions");
  loadSessions();
};

async function loadIntel() {
  const [iocs, rules] = await Promise.all([api("/api/intel/iocs"), api("/api/intel/rules")]);
  $("iocTableBody").innerHTML = iocs.length
    ? iocs
        .map(
          (i) => `<tr>
            <td>${escapeHtml(i.ioc_type)}</td>
            <td>${escapeHtml(i.value)}</td>
            <td>${escapeHtml(i.label)}</td>
            <td><button class="btn btn-sm btn-danger" onclick="deleteIoc(${i.id})">Delete</button></td>
          </tr>`
        )
        .join("")
    : '<tr><td colspan="4" class="empty-state">No IOCs configured.</td></tr>';

  $("ruleTableBody").innerHTML = rules.length
    ? rules
        .map(
          (r) => `<tr>
            <td>${escapeHtml(r.name)}</td>
            <td>${escapeHtml(r.pattern_type)}</td>
            <td>${escapeHtml(r.pattern)}</td>
            <td><button class="btn btn-sm btn-danger" onclick="deleteRule(${r.id})">Delete</button></td>
          </tr>`
        )
        .join("")
    : '<tr><td colspan="4" class="empty-state">No signature rules configured.</td></tr>';
}

window.deleteIoc = async function (id) {
  await api(`/api/intel/iocs/${id}`, { method: "DELETE" });
  loadIntel();
};

window.deleteRule = async function (id) {
  await api(`/api/intel/rules/${id}`, { method: "DELETE" });
  loadIntel();
};

async function loadLiveAndWatch() {
  try {
    const [watch, live] = await Promise.all([api("/api/live/watch"), api("/api/live/interfaces")]);
    $("watchStatusText").textContent = `${watch.watch_dir} (${watch.pending_files.length} pending)`;
    const sel = $("liveIfaceSelect");
    sel.innerHTML = "";
    if (live.available && live.interfaces.length) {
      for (const iface of live.interfaces) {
        const opt = document.createElement("option");
        opt.value = iface.split(".")[0].trim();
        opt.textContent = iface;
        sel.appendChild(opt);
      }
      $("startLiveBtn").disabled = false;
      $("liveStatusText").textContent = `Using ${live.tool}`;
    } else {
      const opt = document.createElement("option");
      opt.textContent = "Unavailable";
      sel.appendChild(opt);
      $("startLiveBtn").disabled = true;
      $("liveStatusText").textContent = live.message || "dumpcap/tshark not found";
    }
  } catch (_) {}
}

async function loadStats() {
  const container = $("statsContent");
  if (!state.activeCaptureId) {
    container.innerHTML = '<div class="empty-state">Select a specific capture to view statistics.</div>';
    return;
  }
  const stats = await api(`/api/captures/${state.activeCaptureId}/stats`);
  const maxProto = Math.max(1, ...stats.protocols.map((p) => p.packets));
  const maxEp = Math.max(1, ...stats.top_endpoints.map((e) => e.packets));
  const maxBucket = Math.max(1, ...stats.timeline.map((b) => b.packets));

  container.innerHTML = `
    <div class="kpi-row">
      <div class="kpi-box"><div class="kpi-label">Total Packets</div><div class="kpi-value">${stats.packet_count}</div></div>
      <div class="kpi-box"><div class="kpi-label">Total Sessions</div><div class="kpi-value">${stats.session_count}</div></div>
      <div class="kpi-box"><div class="kpi-label">Total Volume</div><div class="kpi-value">${formatBytes(stats.total_bytes)}</div></div>
      <div class="kpi-box"><div class="kpi-label">Protocols</div><div class="kpi-value">${stats.protocols.length}</div></div>
    </div>

    <div class="stat-card" style="grid-column: span 2;">
      <h3>Capture Timeline (Click any bucket to filter packets)</h3>
      <div class="timeline-bars">
        ${stats.timeline
          .map(
            (b) =>
              `<div class="timeline-bar" style="height:${Math.max(4, (b.packets / maxBucket) * 100)}%; cursor:pointer;" onclick="brushTimeline(${b.start}, ${b.end})" title="${b.packets} pkts (${formatBytes(b.bytes)})"></div>`
          )
          .join("")}
      </div>
    </div>

    <div class="stat-card">
      <h3>Protocol Distribution</h3>
      ${stats.protocols
        .map(
          (p) => `
        <div class="bar-row">
          <span>${escapeHtml(p.protocol)}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${(p.packets / maxProto) * 100}%"></div></div>
          <span class="muted">${p.packets} pkts</span>
        </div>`
        )
        .join("")}
    </div>

    <div class="stat-card">
      <h3>Top Endpoints</h3>
      ${stats.top_endpoints
        .map(
          (ep) => `
        <div class="bar-row" style="cursor:pointer" onclick="filterByIp('${escapeHtml(ep.ip)}')">
          <span>${escapeHtml(ep.ip)}</span>
          <div class="bar-track"><div class="bar-fill" style="width:${(ep.packets / maxEp) * 100}%"></div></div>
          <span class="muted">${ep.packets} pkts</span>
        </div>`
        )
        .join("")}
    </div>
  `;
}

window.brushTimeline = function (startEpoch, endEpoch) {
  state.startTime = new Date(startEpoch * 1000).toISOString();
  state.endTime = new Date(endEpoch * 1000).toISOString();
  updateTimeBadge();
  state.packetPage = 0;
  switchTab("packets");
  loadPackets();
};

window.filterByIp = function (ip) {
  state.displayFilter = `ip.addr == ${ip}`;
  $("displayFilterInput").value = state.displayFilter;
  saveFilterHistory(state.displayFilter);
  state.packetPage = 0;
  switchTab("packets");
  loadPackets();
};

function switchTab(tabName) {
  state.activeTab = tabName;
  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === tabName);
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${tabName}`);
  });
  $("filterBar").style.display = tabName === "packets" ? "flex" : "none";
}

async function refreshActiveTab() {
  if (state.activeTab === "packets") await loadPackets();
  else if (state.activeTab === "sessions") await loadSessions();
  else if (state.activeTab === "spiview") await loadSPIView();
  else if (state.activeTab === "conversations") await loadConversations();
  else if (state.activeTab === "intel") await loadIntel();
  else if (state.activeTab === "stats") await loadStats();
  else if (state.activeTab === "captures") {
    await loadCaptures();
    await loadLiveAndWatch();
  }
}

function initEvents() {
  renderFilterHistory();

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchTab(btn.dataset.tab);
      refreshActiveTab();
    });
  });

  $("captureSelect").addEventListener("change", (e) => {
    state.activeCaptureId = e.target.value ? Number(e.target.value) : null;
    state.packetPage = 0;
    state.selectedPacketId = null;
    state.selectedSessionId = null;
    state.startTime = null;
    state.endTime = null;
    updateTimeBadge();
    refreshActiveTab();
  });

  $("applyFilterBtn").addEventListener("click", () => {
    state.displayFilter = $("displayFilterInput").value.trim();
    saveFilterHistory(state.displayFilter);
    state.packetPage = 0;
    loadPackets();
  });

  $("displayFilterInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      state.displayFilter = $("displayFilterInput").value.trim();
      saveFilterHistory(state.displayFilter);
      state.packetPage = 0;
      loadPackets();
    }
  });

  $("filterHistorySelect").addEventListener("change", (e) => {
    if (!e.target.value) return;
    $("displayFilterInput").value = e.target.value;
    state.displayFilter = e.target.value;
    state.packetPage = 0;
    loadPackets();
    e.target.value = "";
  });

  $("clearFilterBtn").addEventListener("click", () => {
    $("displayFilterInput").value = "";
    state.displayFilter = "";
    state.startTime = null;
    state.endTime = null;
    updateTimeBadge();
    state.packetPage = 0;
    loadPackets();
  });

  $("exportPacketsBtn").addEventListener("click", () => {
    const params = buildPacketParams(false);
    window.location.href = `/api/packets/export?${params.toString()}`;
  });

  document.querySelectorAll(".chip[data-filter]").forEach((chip) => {
    chip.addEventListener("click", () => {
      $("displayFilterInput").value = chip.dataset.filter;
      state.displayFilter = chip.dataset.filter;
      saveFilterHistory(state.displayFilter);
      state.packetPage = 0;
      loadPackets();
    });
  });

  $("pktPrevBtn").addEventListener("click", () => {
    if (state.packetPage > 0) {
      state.packetPage -= 1;
      loadPackets();
    }
  });

  $("pktNextBtn").addEventListener("click", () => {
    state.packetPage += 1;
    loadPackets();
  });

  $("sessionSearchBtn").addEventListener("click", () => {
    state.sessionPage = 0;
    loadSessions();
  });
  $("sessionSortSelect").addEventListener("change", () => {
    state.sessionPage = 0;
    loadSessions();
  });
  $("sessionSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      state.sessionPage = 0;
      loadSessions();
    }
  });

  $("sessionPageSizeSelect").addEventListener("change", (e) => {
    state.sessionLimit = Number(e.target.value);
    state.sessionPage = 0;
    loadSessions();
  });
  $("sessPrevBtn").addEventListener("click", () => {
    if (state.sessionPage > 0) {
      state.sessionPage -= 1;
      loadSessions();
    }
  });
  $("sessNextBtn").addEventListener("click", () => {
    state.sessionPage += 1;
    loadSessions();
  });

  $("tlBoundingSelect").addEventListener("change", (e) => {
    state.timelineBounding = e.target.value;
    loadTimeline();
  });

  $("tlMetricGroup").querySelectorAll(".tl-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("tlMetricGroup").querySelectorAll(".tl-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.timelineMetric = btn.dataset.metric;
      loadTimeline();
    });
  });

  $("tlStyleGroup").querySelectorAll(".tl-pill").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("tlStyleGroup").querySelectorAll(".tl-pill").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.timelineStyle = btn.dataset.style;
      drawTimelineCanvas();
    });
  });

  $("tlApplyTimeBtn").addEventListener("click", () => {
    const s = $("tlStartInput").value.trim();
    const e = $("tlEndInput").value.trim();
    state.startTime = s ? new Date(s.replace(" ", "T") + (s.endsWith("Z") ? "" : "Z")).toISOString() : null;
    state.endTime = e ? new Date(e.replace(" ", "T") + (e.endsWith("Z") ? "" : "Z")).toISOString() : null;
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  $("tlResetZoomBtn").addEventListener("click", () => {
    state.startTime = null;
    state.endTime = null;
    $("tlStartInput").value = "";
    $("tlEndInput").value = "";
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  $("tlZoomOutBtn").addEventListener("click", () => {
    const data = state.timelineData;
    if (!data || !data.start_time || !data.end_time) return;
    const s = new Date(data.start_time).getTime();
    const e = new Date(data.end_time).getTime();
    const half = Math.max(500, (e - s) / 2);
    state.startTime = new Date(s - half).toISOString();
    state.endTime = new Date(e + half).toISOString();
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  $("tlZoomInBtn").addEventListener("click", () => {
    const data = state.timelineData;
    if (!data || !data.start_time || !data.end_time) return;
    const s = new Date(data.start_time).getTime();
    const e = new Date(data.end_time).getTime();
    const quarter = (e - s) / 4;
    if (quarter < 100) return;
    state.startTime = new Date(s + quarter).toISOString();
    state.endTime = new Date(e - quarter).toISOString();
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });

  // Canvas drag-brush zoom & hover tooltip
  const tlCanvas = $("arkimeTimelineCanvas");
  let dragStartX = null;
  tlCanvas.addEventListener("mousedown", (e) => {
    const rect = tlCanvas.getBoundingClientRect();
    dragStartX = e.clientX - rect.left;
  });
  tlCanvas.addEventListener("mousemove", (e) => {
    const rect = tlCanvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const data = state.timelineData;
    if (data && data.buckets && data.buckets.length) {
      const padL = 42;
      const plotW = tlCanvas.width - padL - 12;
      const idx = Math.floor(((x - padL) / plotW) * data.buckets.length);
      if (idx >= 0 && idx < data.buckets.length) {
        const b = data.buckets[idx];
        $("tlHoverInfo").textContent = `${formatAxisTime(b.start)}  |  ${state.timelineMetric}: ${b.value}`;
      }
    }
    if (dragStartX !== null) {
      drawTimelineCanvas({ x1: dragStartX, x2: x });
    }
  });
  window.addEventListener("mouseup", (e) => {
    if (dragStartX === null) return;
    const rect = tlCanvas.getBoundingClientRect();
    const dragEndX = e.clientX - rect.left;
    const startX = dragStartX;
    dragStartX = null;

    const data = state.timelineData;
    if (!data || !data.buckets || !data.buckets.length || Math.abs(dragEndX - startX) < 8) {
      drawTimelineCanvas();
      return;
    }
    const padL = 42;
    const plotW = tlCanvas.width - padL - 12;
    const i1 = Math.max(0, Math.min(data.buckets.length - 1, Math.floor(((Math.min(startX, dragEndX) - padL) / plotW) * data.buckets.length)));
    const i2 = Math.max(0, Math.min(data.buckets.length - 1, Math.floor(((Math.max(startX, dragEndX) - padL) / plotW) * data.buckets.length)));
    state.startTime = new Date(data.buckets[i1].start * 1000).toISOString();
    state.endTime = new Date(data.buckets[i2].end * 1000).toISOString();
    updateTimeBadge();
    state.sessionPage = 0;
    loadSessions();
  });
  window.addEventListener("resize", () => {
    if (state.activeTab === "sessions") drawTimelineCanvas();
  });

  $("filterByFlowBtn").addEventListener("click", () => {
    if (!state.selectedSessionFlowId) return;
    state.displayFilter = `flow.id == "${state.selectedSessionFlowId}"`;
    $("displayFilterInput").value = state.displayFilter;
    state.packetPage = 0;
    switchTab("packets");
    loadPackets();
  });

  $("exportSessionPcapBtn").addEventListener("click", () => {
    if (!state.selectedSessionId) return;
    window.location.href = `/api/sessions/${state.selectedSessionId}/pcap`;
  });

  $("fileUploadInput").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (file) await uploadFile(file);
    e.target.value = "";
  });

  const dz = $("uploadDropzone");
  dz.addEventListener("dragover", (e) => {
    e.preventDefault();
    dz.classList.add("dragover");
  });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const file = e.dataTransfer.files[0];
    if (file) await uploadFile(file);
  });

  $("spiRefreshBtn").addEventListener("click", loadSPIView);
  $("spiGraphFieldSelect").addEventListener("change", loadSPIView);
  $("spiSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadSPIView();
  });

  $("addIocBtn").addEventListener("click", async () => {
    const val = $("iocValueInput").value.trim();
    if (!val) return;
    await api("/api/intel/iocs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ioc_type: $("iocTypeSelect").value,
        value: val,
        label: $("iocLabelInput").value.trim() || "ioc",
      }),
    });
    $("iocValueInput").value = "";
    loadIntel();
  });

  $("addRuleBtn").addEventListener("click", async () => {
    const name = $("ruleNameInput").value.trim();
    const pattern = $("rulePatternInput").value;
    if (!name || !pattern) return;
    await api("/api/intel/rules", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name,
        pattern,
        pattern_type: $("ruleTypeSelect").value,
      }),
    });
    $("ruleNameInput").value = "";
    $("rulePatternInput").value = "";
    loadIntel();
  });

  $("scanCaptureIntelBtn").addEventListener("click", async () => {
    if (!state.activeCaptureId) {
      $("intelScanStatus").textContent = "Select a capture first.";
      return;
    }
    const res = await api(`/api/intel/scan/${state.activeCaptureId}`, { method: "POST" });
    $("intelScanStatus").textContent = `Scan complete: ${res.matched_sessions} session(s) matched.`;
  });

  $("scanWatchBtn").addEventListener("click", async () => {
    const res = await api("/api/live/watch/scan", { method: "POST" });
    await loadCaptures();
    await loadLiveAndWatch();
    $("watchStatusText").textContent += ` | Ingested ${res.ingested.length} file(s)`;
  });

  $("startLiveBtn").addEventListener("click", async () => {
    $("liveStatusText").textContent = "Capturing...";
    const res = await api("/api/live/capture", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        interface: $("liveIfaceSelect").value,
        duration_sec: Number($("liveDurationInput").value) || 5,
      }),
    });
    await loadCaptures();
    $("liveStatusText").textContent = `Captured #${res.id} (${res.packet_count} pkts)`;
  });

  // Keyboard navigation: Ctrl+K focuses filter/search, ArrowUp/ArrowDown steps packet rows
  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (state.activeTab === "packets") $("displayFilterInput").focus();
      else if (state.activeTab === "sessions") $("sessionSearchInput").focus();
      else if (state.activeTab === "spiview") $("spiSearchInput").focus();
      else if (state.activeTab === "conversations") $("convSearchInput").focus();
      return;
    }
    if (document.activeElement && ["INPUT", "TEXTAREA", "SELECT"].includes(document.activeElement.tagName)) return;
    if (state.activeTab === "packets" && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
      const rows = Array.from(document.querySelectorAll("#packetTableBody tr[data-packet-id]"));
      if (!rows.length) return;
      e.preventDefault();
      const idx = rows.findIndex((r) => Number(r.dataset.packetId) === state.selectedPacketId);
      const nextIdx = e.key === "ArrowDown" ? Math.min(rows.length - 1, idx + 1) : Math.max(0, idx <= 0 ? 0 : idx - 1);
      selectPacket(Number(rows[nextIdx].dataset.packetId));
      rows[nextIdx].scrollIntoView({ block: "nearest" });
    }
  });

  $("toggleConvGraphBtn").addEventListener("click", () => {
    state.showConvGraph = !state.showConvGraph;
    $("convGraphPane").style.display = state.showConvGraph ? "flex" : "none";
    if (state.showConvGraph) loadConversations();
  });

  $("convSearchBtn").addEventListener("click", loadConversations);
  $("convSortSelect").addEventListener("change", loadConversations);
  $("convSearchInput").addEventListener("keydown", (e) => {
    if (e.key === "Enter") loadConversations();
  });

  $("refreshCapturesBtn").addEventListener("click", loadCaptures);
}

(async function boot() {
  initEvents();
  await loadCaptures();
  await refreshActiveTab();
})();
