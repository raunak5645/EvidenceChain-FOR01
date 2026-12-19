const STORAGE_KEY = "evidencechain_for01_v1";
const runtimeFiles = new Map(); // Stores synthetic bytes in memory for 1-click demo verification

let vault = [];
let selectedId = null;
let pendingDemoFile = null;

// --- Pure-JS SHA-256 fallback (ensures hashing works even on file:// without HTTPS) ---
function sha256Fallback(uint8Array) {
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const rotr = (n, x) => (x >>> n) | (x << (32 - n));

  const len = uint8Array.length;
  const padLen = ((len + 9 + 63) >> 6) << 6;
  const padded = new Uint8Array(padLen);
  padded.set(uint8Array);
  padded[len] = 0x80;

  const dv = new DataView(padded.buffer);
  dv.setUint32(padLen - 8, Math.floor(len / 0x20000000), false);
  dv.setUint32(padLen - 4, (len << 3) >>> 0, false);

  const W = new Uint32Array(64);
  for (let offset = 0; offset < padLen; offset += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(offset + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(7, W[i - 15]) ^ rotr(18, W[i - 15]) ^ (W[i - 15] >>> 3);
      const s1 = rotr(17, W[i - 2]) ^ rotr(19, W[i - 2]) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(6, e) ^ rotr(11, e) ^ rotr(25, e);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = rotr(2, a) ^ rotr(13, a) ^ rotr(22, a);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
    H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
    H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
  }
  return H.map(x => x.toString(16).padStart(8, "0")).join("");
}

async function computeSHA256(bytes) {
  if (window.crypto && window.crypto.subtle) {
    const hashBuffer = await window.crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(hashBuffer))
      .map(b => b.toString(16).padStart(2, "0"))
      .join("");
  }
  return sha256Fallback(bytes);
}

async function hashText(text) {
  return computeSHA256(new TextEncoder().encode(text));
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, m => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[m]));
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}

function saveVault() {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(vault));
}

async function createCustodyBlock(index, action, from, to, role, note, fileHash, prevHash) {
  const timestamp = new Date().toISOString();
  const payload = `${index}|${timestamp}|${action}|${from}|${to}|${role}|${note}|${fileHash}|${prevHash}`;
  const blockHash = await hashText(payload);
  return { index, timestamp, action, from, to, role, note, fileHash, prevHash, blockHash };
}

// --- Seed Realistic Synthetic Demo Data ---
async function seedDemoData() {
  const sampleText1 = "SYNTHETIC CCTV LOG #09\nCAM_ID: NORTH_GATE_04\nEVENT: Badge swipe anomaly at 02:14:09 UTC\nSTATUS: Simulated demo artifact for FOR01";
  const bytes1 = new TextEncoder().encode(sampleText1);
  const hash1 = await computeSHA256(bytes1);

  const b0 = await createCustodyBlock(0, "SEALED", "Field Intake", "Insp. A. Verma", "First Responder", "Initial digital seizure at simulated scene", hash1, "0".repeat(64));
  const b1 = await createCustodyBlock(1, "TRANSFERRED", "Insp. A. Verma", "Dr. N. Rao", "Forensic Analyst", "Transferred for hash verification & metadata review", hash1, b0.blockHash);

  const sampleText2 = "SYNTHETIC NETWORK CAPTURE SUMMARY\nSRC: 198.51.100.24 (RFC 5737 Test Net)\nDST: 203.0.113.10\nPACKETS: 412\nNOTE: Fictional test data";
  const bytes2 = new TextEncoder().encode(sampleText2);
  const hash2 = await computeSHA256(bytes2);
  const c0 = await createCustodyBlock(0, "SEALED", "Cyber Triage", "S. Iyer", "Forensic Analyst", "Captured synthetic PCAP summary", hash2, "0".repeat(64));

  vault = [
    {
      id: "EV-1001",
      caseId: "CASE-2026-041",
      title: "North Gate CCTV Access Log (Synthetic)",
      fileName: "north_gate_cctv_demo.log",
      fileSize: bytes1.length,
      sha256: hash1,
      currentHolder: "Dr. N. Rao",
      currentRole: "Forensic Analyst",
      samplePayload: sampleText1,
      chain: [b0, b1]
    },
    {
      id: "EV-1002",
      caseId: "CASE-2026-044",
      title: "Mock Firewall Packet Summary",
      fileName: "firewall_capture_demo.txt",
      fileSize: bytes2.length,
      sha256: hash2,
      currentHolder: "S. Iyer",
      currentRole: "Forensic Analyst",
      samplePayload: sampleText2,
      chain: [c0]
    }
  ];

  runtimeFiles.set("EV-1001", bytes1);
  runtimeFiles.set("EV-1002", bytes2);
  selectedId = "EV-1001";
  saveVault();
}

// --- Render UI ---
function renderAll() {
  const totalTransfers = vault.reduce((acc, item) => acc + item.chain.length, 0);
  document.getElementById("statTotal").textContent = vault.length;
  document.getElementById("statTransfers").textContent = totalTransfers;

  renderVaultList();
  renderVerifyDropdown();
  renderDetails();
}

function renderVaultList() {
  const listEl = document.getElementById("evidenceList");
  const query = document.getElementById("searchInput").value.trim().toLowerCase();
  const filtered = vault.filter(item =>
    item.caseId.toLowerCase().includes(query) ||
    item.title.toLowerCase().includes(query) ||
    item.fileName.toLowerCase().includes(query)
  );

  if (!filtered.length) {
    listEl.innerHTML = `<div class="empty-state">No matching evidence found.</div>`;
    return;
  }

  listEl.innerHTML = filtered.map(item => `
    <div class="ev-item ${item.id === selectedId ? "active" : ""}" data-id="${escapeHtml(item.id)}">
      <div>
        <div class="ev-title">${escapeHtml(item.title)}</div>
        <div class="ev-meta">${escapeHtml(item.caseId)} • ${escapeHtml(item.fileName)} (${formatBytes(item.fileSize)}) • Holder: ${escapeHtml(item.currentHolder)}</div>
      </div>
      <span class="badge">SEALED • ${item.chain.length} logs</span>
    </div>
  `).join("");

  listEl.querySelectorAll(".ev-item").forEach(el => {
    el.addEventListener("click", () => {
      selectedId = el.dataset.id;
      renderVaultList();
      renderDetails();
    });
  });
}

function renderVerifyDropdown() {
  const select = document.getElementById("verifySelect");
  const prev = select.value;
  select.innerHTML = vault.map(item =>
    `<option value="${escapeHtml(item.id)}">${escapeHtml(item.caseId)} — ${escapeHtml(item.title)}</option>`
  ).join("");
  if (prev && vault.some(v => v.id === prev)) select.value = prev;
  else if (selectedId) select.value = selectedId;
}

function renderDetails() {
  const item = vault.find(v => v.id === selectedId);
  const emptyEl = document.getElementById("detailEmpty");
  const panelEl = document.getElementById("detailPanel");

  if (!item) {
    emptyEl.classList.remove("hidden");
    panelEl.classList.add("hidden");
    return;
  }

  emptyEl.classList.add("hidden");
  panelEl.classList.remove("hidden");

  document.getElementById("detailTitle").textContent = `${item.caseId} — ${item.title}`;
  document.getElementById("detailMeta").textContent = `File: ${item.fileName} (${formatBytes(item.fileSize)}) • Current Custodian: ${item.currentHolder} (${item.currentRole})`;
  document.getElementById("detailHash").textContent = item.sha256;

  const timelineEl = document.getElementById("custodyTimeline");
  timelineEl.innerHTML = item.chain.slice().reverse().map(block => `
    <div class="block-card">
      <div class="block-top">
        <span>Block #${block.index} • ${escapeHtml(block.action)}</span>
        <span>${new Date(block.timestamp).toLocaleString()}</span>
      </div>
      <div><strong>${escapeHtml(block.from)}</strong> → <strong>${escapeHtml(block.to)}</strong> (${escapeHtml(block.role)})</div>
      <div class="ev-meta">Note: ${escapeHtml(block.note)}</div>
      <div class="block-hash">Block Hash: ${block.blockHash.slice(0, 32)}... | Prev: ${block.prevHash.slice(0, 16)}...</div>
    </div>
  `).join("");
}

// --- Event Listeners ---
document.getElementById("loadDemoFileBtn").addEventListener("click", () => {
  const id = Math.floor(100 + Math.random() * 900);
  const text = `SYNTHETIC FORENSIC ARTIFACT #${id}\nGenerated: ${new Date().toISOString()}\nDevice: Lab-Sim-Node-0${id % 5}\nIntegrity Note: Fictional sample file for Hackday 2.0.`;
  pendingDemoFile = {
    name: `synthetic_evidence_${id}.txt`,
    bytes: new TextEncoder().encode(text),
    text
  };
  document.getElementById("fileInput").value = "";
  document.getElementById("filePreview").textContent = `Ready: ${pendingDemoFile.name} (${formatBytes(pendingDemoFile.bytes.length)})`;
  if (!document.getElementById("caseId").value) document.getElementById("caseId").value = `CASE-2026-${id}`;
  if (!document.getElementById("evidenceTitle").value) document.getElementById("evidenceTitle").value = `Simulated Device Log #${id}`;
  if (!document.getElementById("custodianName").value) document.getElementById("custodianName").value = "Officer R. Sharma";
});

document.getElementById("fileInput").addEventListener("change", (e) => {
  const file = e.target.files[0];
  pendingDemoFile = null;
  document.getElementById("filePreview").textContent = file
    ? `Selected: ${file.name} (${formatBytes(file.size)})`
    : "No file selected yet.";
});

document.getElementById("intakeForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fileInput = document.getElementById("fileInput");
  const file = fileInput.files[0];

  let fileName, bytes, samplePayload = null;
  if (file) {
    fileName = file.name;
    bytes = new Uint8Array(await file.arrayBuffer());
  } else if (pendingDemoFile) {
    fileName = pendingDemoFile.name;
    bytes = pendingDemoFile.bytes;
    samplePayload = pendingDemoFile.text;
  } else {
    alert("Please upload a dummy file or click 'Generate Sample Synthetic File'.");
    return;
  }

  const sha256 = await computeSHA256(bytes);
  const id = `EV-${Date.now().toString().slice(-4)}`;
  const caseId = document.getElementById("caseId").value.trim();
  const title = document.getElementById("evidenceTitle").value.trim();
  const custodian = document.getElementById("custodianName").value.trim();
  const role = document.getElementById("custodianRole").value;

  const genesis = await createCustodyBlock(0, "SEALED", "Evidence Intake", custodian, role, "Initial SHA-256 fingerprint sealed to vault", sha256, "0".repeat(64));

  vault.unshift({
    id, caseId, title, fileName,
    fileSize: bytes.length,
    sha256,
    currentHolder: custodian,
    currentRole: role,
    samplePayload,
    chain: [genesis]
  });

  runtimeFiles.set(id, bytes);
  selectedId = id;
  pendingDemoFile = null;
  saveVault();
  e.target.reset();
  document.getElementById("filePreview").textContent = "Evidence sealed successfully!";
  renderAll();
});

document.getElementById("transferForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const item = vault.find(v => v.id === selectedId);
  if (!item) return;

  const to = document.getElementById("transferTo").value.trim();
  const role = document.getElementById("transferRole").value;
  const note = document.getElementById("transferNote").value.trim();
  const lastBlock = item.chain[item.chain.length - 1];

  const newBlock = await createCustodyBlock(
    item.chain.length, "TRANSFERRED", item.currentHolder, to, role, note, item.sha256, lastBlock.blockHash
  );

  item.chain.push(newBlock);
  item.currentHolder = to;
  item.currentRole = role;
  saveVault();
  e.target.reset();
  renderAll();
});

function showVerifyOutcome(isMatch, label, expectedHash, actualHash) {
  const box = document.getElementById("verifyResult");
  box.className = `verify-result ${isMatch ? "ok" : "danger"}`;
  box.innerHTML = isMatch
    ? `<strong>VERIFIED — INTEGRITY INTACT (${escapeHtml(label)})</strong><br/>Exact SHA-256 match confirmed. File has NOT been altered.<code>${actualHash}</code>`
    : `<strong>ALERT — TAMPERING DETECTED (${escapeHtml(label)})</strong><br/>Hash mismatch! Even a 1-byte edit changes the cryptographic digest.<code>Vault SHA-256:  ${expectedHash}\nTested SHA-256: ${actualHash}</code>`;
}

document.getElementById("verifyFileInput").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  const item = vault.find(v => v.id === document.getElementById("verifySelect").value);
  if (!file || !item) return;
  const bytes = new Uint8Array(await file.arrayBuffer());
  const actualHash = await computeSHA256(bytes);
  showVerifyOutcome(actualHash === item.sha256, file.name, item.sha256, actualHash);
});

async function runSimulatedVerify(tamper) {
  const item = vault.find(v => v.id === document.getElementById("verifySelect").value);
  if (!item) return;
  let bytes = runtimeFiles.get(item.id);
  if (!bytes && item.samplePayload) {
    bytes = new TextEncoder().encode(item.samplePayload);
  }
  if (!bytes) {
    alert("For files uploaded in an earlier browser session, re-upload the file above to verify it.");
    return;
  }
  const testBytes = new Uint8Array(bytes);
  if (tamper && testBytes.length > 0) {
    testBytes[testBytes.length - 1] = testBytes[testBytes.length - 1] ^ 0x01; // Flip 1 bit
  }
  const actualHash = await computeSHA256(testBytes);
  showVerifyOutcome(!tamper && actualHash === item.sha256, tamper ? "1-Bit Modified Copy" : "Original Vault Copy", item.sha256, actualHash);
}

document.getElementById("testValidBtn").addEventListener("click", () => runSimulatedVerify(false));
document.getElementById("testTamperBtn").addEventListener("click", () => runSimulatedVerify(true));

document.getElementById("verifyLedgerBtn").addEventListener("click", async () => {
  let valid = true;
  let checkedBlocks = 0;

  for (const item of vault) {
    for (let i = 0; i < item.chain.length; i++) {
      const b = item.chain[i];
      const expectedPrev = i === 0 ? "0".repeat(64) : item.chain[i - 1].blockHash;
      const payload = `${b.index}|${b.timestamp}|${b.action}|${b.from}|${b.to}|${b.role}|${b.note}|${b.fileHash}|${b.prevHash}`;
      const recomputed = await hashText(payload);
      if (b.prevHash !== expectedPrev || b.blockHash !== recomputed) valid = false;
      checkedBlocks++;
    }
  }

  const banner = document.getElementById("ledgerBanner");
  const stat = document.getElementById("statIntegrity");
  banner.className = `ledger-banner ${valid ? "ok" : "danger"}`;
  banner.textContent = valid
    ? `Audit Passed: All ${checkedBlocks} custody blocks across ${vault.length} evidence items are cryptographically linked and untampered.`
    : `Audit Warning: Chain-of-custody ledger tampering detected!`;
  stat.textContent = valid ? "INTACT" : "COMPROMISED";
  stat.className = `stat-value ${valid ? "ok" : "danger"}`;
});

document.getElementById("copyHashBtn").addEventListener("click", () => {
  const hash = document.getElementById("detailHash").textContent;
  navigator.clipboard?.writeText(hash);
  document.getElementById("copyHashBtn").textContent = "Copied!";
  setTimeout(() => (document.getElementById("copyHashBtn").textContent = "Copy"), 1500);
});

document.getElementById("exportJsonBtn").addEventListener("click", () => {
  const item = vault.find(v => v.id === selectedId);
  if (!item) return;
  const blob = new Blob([JSON.stringify(item, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${item.caseId}_${item.id}_audit.json`;
  a.click();
});

document.getElementById("searchInput").addEventListener("input", renderVaultList);

document.getElementById("resetDemoBtn").addEventListener("click", async () => {
  localStorage.removeItem(STORAGE_KEY);
  runtimeFiles.clear();
  await seedDemoData();
  document.getElementById("verifyResult").classList.add("hidden");
  document.getElementById("ledgerBanner").classList.add("hidden");
  renderAll();
});

// --- Boot ---
(async function init() {
  const saved = localStorage.getItem(STORAGE_KEY);
  if (saved) {
    try {
      vault = JSON.parse(saved);
      selectedId = vault[0]?.id || null;
    } catch {
      await seedDemoData();
    }
  } else {
    await seedDemoData();
  }
  renderAll();
})();