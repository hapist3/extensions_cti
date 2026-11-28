const api = typeof browser !== "undefined" ? browser : chrome;
const VT = "https://www.virustotal.com/gui";

function refang(s) {
  return s
    .replace(/hxxp/gi, "http")
    .replace(/fxp/gi, "ftp")
    .replace(/\[:\/\/\]|\[:\]/g, (m) => (m === "[:]" ? ":" : "://"))
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, ".")
    .replace(/\[@\]|\(at\)|\[at\]/gi, "@")
    .replace(/^[\s"'<>(),;]+|[\s"'<>(),;]+$/g, "");
}

const RE = {
  hash: /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i,
  ipv4: /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/,
  url: /^(?:https?|ftp):\/\/\S+$/i,
  domain: /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i,
};

function classify(token) {
  const v = refang(token);
  if (RE.hash.test(v)) return { type: "hash", value: v.toLowerCase() };
  if (RE.ipv4.test(v)) return { type: "ip", value: v };
  if (RE.url.test(v)) return { type: "url", value: v };
  if (RE.domain.test(v)) return { type: "domain", value: v.toLowerCase() };
  return null;
}

function buildUrl(raw) {
  const text = (raw || "").trim();
  if (!text) return null;
  // La sélection entière d'abord, puis le premier token reconnu.
  let ioc = classify(text);
  if (!ioc) {
    for (const tok of text.split(/\s+/)) {
      ioc = classify(tok);
      if (ioc) break;
    }
  }
  if (!ioc) return `${VT}/search/${encodeURIComponent(refang(text))}`;
  switch (ioc.type) {
    case "hash":
      return `${VT}/file/${ioc.value}`;
    case "ip":
      return `${VT}/ip-address/${ioc.value}`;
    case "domain":
      return `${VT}/domain/${ioc.value}`;
    default:
      return `${VT}/search/${encodeURIComponent(ioc.value)}`;
  }
}

function open(raw, tab) {
  const url = buildUrl(raw);
  if (!url) return;
  const props = { url };
  if (tab && typeof tab.index === "number") props.index = tab.index + 1;
  api.tabs.create(props);
}

api.runtime.onInstalled.addListener(() => {
  api.contextMenus.create({
    id: "vt-send",
    title: "Analyser sur VirusTotal",
    contexts: ["selection", "link"],
  });
});

api.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId !== "vt-send") return;
  open(info.selectionText || info.linkUrl, tab);
});

api.commands.onCommand.addListener(async (command, tab) => {
  if (command !== "send-to-virustotal") return;
  try {
    const [res] = await api.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => window.getSelection().toString(),
    });
    open(res && res.result, tab);
  } catch (e) {
    console.error("VT sender:", e);
  }
});