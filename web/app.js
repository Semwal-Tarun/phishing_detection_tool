"use strict";
const $ = id => document.getElementById(id);
const input = $("url");
const report = $("report");
const samples = [...document.querySelectorAll("[data-sample]")];
const guide = document.querySelector("dialog");
const advice = {
  Phishing: ["Avoid opening this link.", "Go directly to the official app or website instead. Never enter passwords or payment details here."],
  Suspicious: ["Verify before opening.", "Confirm the link with the sender through a separate, trusted channel."],
  Safe: ["No strong warning signs.", "A low score cannot guarantee safety. Check the domain before sharing personal information."]
};
const confidence = {
  Phishing: "Strong signs of phishing",
  Suspicious: "Some signs of phishing",
  Safe: "Few or no signs of phishing"
};
const sections = {
  host: "Hostname", userinfo: "User information", path: "Page path",
  query: "Query parameter", port: "Web port"
};
const displayLabel = label => label === "Safe" ? "Low risk" : label;
const tone = points => points >= 30 ? "high" : points >= 15 ? "mid" : "low";
const svgNS = "http://www.w3.org/2000/svg";
let revision = 0;
let current;
let feedbackTimer;
let activeSignal = -1;

function el(tag, text, name) {
  const node = document.createElement(tag);
  if (name) node.className = name;
  if (text !== undefined) node.textContent = text;
  return node;
}

function icon(name) {
  const svg = document.createElementNS(svgNS, "svg");
  const use = document.createElementNS(svgNS, "use");
  use.setAttribute("href", "#" + name);
  svg.setAttribute("aria-hidden", "true");
  svg.append(use);
  return svg;
}

function error(message) {
  $("error").hidden = !message;
  $("error").textContent = message;
  input.setAttribute("aria-invalid", String(!!message));
}

function reset() {
  revision++;
  current = undefined;
  report.hidden = true;
  $("address").replaceChildren();
  $("findings").replaceChildren();
  $("notice").hidden = true;
  $("scan").disabled = false;
  $("paste").hidden = !!input.value;
  $("clearBtn").hidden = !input.value;
  samples.forEach(b => b.setAttribute("aria-pressed", "false"));
  error("");
}

function drawMeter(score) {
  const dial = $("dial");
  dial.replaceChildren();
  const point = (angle, radius) => [
    120 + Math.cos(angle) * radius, 120 + Math.sin(angle) * radius
  ].join(",");
  for (let i = 0; i < 50; i++) {
    const from = Math.PI * (1 + i / 50);
    const to = from + Math.PI * .0148;
    const tick = document.createElementNS(svgNS, "path");
    tick.setAttribute("d", "M" + point(from, 116) + "L" + point(to, 116)
      + "L" + point(to, 91) + "L" + point(from, 91) + "Z");
    if (i * 2 < score) tick.classList.add("fill");
    dial.append(tick);
  }
  $("score").textContent = score;
}

function printable(value) {
  return value.replace(/[\p{Cc}\p{Cf}]/gu, "�");
}

// Python counts Unicode code points. Array.from keeps the same offsets.
function drawAddress(selected = -1) {
  const box = $("address");
  box.replaceChildren();
  for (const [name, value] of Object.entries(current.parts)) {
    if (!value) continue;
    const chars = Array.from(printable(value));
    const signals = current.signals.filter(s => s.field === name);
    const selectedSignal = current.signals[selected];
    const cuts = [...new Set([0, chars.length, ...signals.flatMap(s => [s.start, s.end])])]
      .sort((a, b) => a - b);
    for (let i = 1; i < cuts.length; i++) {
      const start = cuts[i - 1];
      const text = chars.slice(start, cuts[i]).join("");
      const hits = signals.filter(s => s.start <= start && start < s.end);
      if (!hits.length) {
        box.append(document.createTextNode(text));
        continue;
      }
      const focused = hits.includes(selectedSignal);
      const hit = focused ? selectedSignal : hits[0];
      const mark = el("mark", text, tone(hit.points) + (focused ? " focus" : ""));
      mark.title = hits.map(s => s.title).join(" · ");
      box.append(mark);
    }
  }
  if (selected >= 0) {
    const mark = box.querySelector(".focus");
    if (mark) box.scrollTop += mark.getBoundingClientRect().top - box.getBoundingClientRect().top - 20;
  }
}

function finding(signal, index) {
  const item = el("details", undefined, tone(signal.points));
  const header = el("summary");
  const name = el("span");
  const detail = el("bdi", printable(signal.detail), "fragment");
  detail.dir = "ltr";
  name.append(el("strong", signal.title), detail);
  header.append(el("i"), name, el("b", "+" + signal.points, "points"), icon("down"));
  const source = el("p", sections[signal.field] + " · " + signal.source, "source");
  item.append(header, source);
  const group = el("div", undefined, "finding");
  group.append(item, el("p", signal.why, "why"));
  item.addEventListener("toggle", () => {
    if (!item.isConnected || !current) return;
    if (item.open) {
      document.querySelectorAll("#findings details[open]").forEach(other => {
        if (other !== item) other.open = false;
      });
      activeSignal = index;
    } else if (activeSignal === index) {
      activeSignal = -1;
    }
    drawAddress(activeSignal);
  });
  return group;
}

function render(result, initial) {
  current = result;
  activeSignal = -1;
  const {label, score, signals, sample} = result;
  report.dataset.label = label;
  $("badge").textContent = sample ? "Example" : "Complete";
  $("label").textContent = displayLabel(label);
  $("confidence").textContent = confidence[label];
  $("count").textContent = signals.length + (signals.length === 1 ? " signal" : " signals");
  drawMeter(score);
  drawAddress();
  const notes = [];
  if (result.inferred) notes.push("HTTPS assumed for analysis.");
  if (result.parts.query || result.parts.userinfo || result.parts.fragment) {
    notes.push("Private URL fields masked.");
  }
  $("note").textContent = notes.join(" ");
  $("note").hidden = !notes.length;
  $("findings").replaceChildren(...signals.map(finding));
  if (!signals.length) {
    $("findings").append(el("p", "No checks matched this address. The page itself was not visited or verified.", "empty"));
  }
  const [headline, action] = advice[label];
  $("advice").replaceChildren(el("strong", headline), document.createTextNode(" " + action));
  report.querySelectorAll(".verdict use, aside use").forEach(use => {
    use.setAttribute("href", label === "Safe" ? "#shield" : "#warning");
  });
  $("copyBtn").querySelector("span").textContent = "Copy report";
  report.hidden = false;
  $("live").textContent = (sample ? "Example. " : "") + displayLabel(label) + ". Confidence score " + score + " out of 100. " + action;
  if (!initial && report.getBoundingClientRect().bottom > window.innerHeight) {
    report.scrollIntoView({block: "start", behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth"});
  }
}

async function scan(payload, initial = false) {
  reset();
  const id = revision;
  if (payload.sample) {
    samples.forEach(b => b.setAttribute("aria-pressed", String(b.dataset.sample === payload.sample)));
  }
  $("scan").disabled = true;
  try {
    const response = await fetch("/scan", {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: JSON.stringify(payload), cache: "no-store", redirect: "error"
    });
    const result = await response.json();
    if (id !== revision) return;
    if (!response.ok) {
      error(result.error);
      input.focus();
      return;
    }
    render(result, initial);
  } catch {
    if (id === revision) error("The local scanner is unavailable. Restart website.py and reload this page.");
  } finally {
    if (id === revision) $("scan").disabled = false;
  }
}

function submit() {
  const value = input.value.trim();
  if (!value) {
    reset();
    error("Paste a web address or upload a text file containing one link.");
    input.focus();
    return;
  }
  scan({url: value});
}

function putText(text, run) {
  const clean = text.trim();
  if (/[\r\n\t]/.test(clean) || !clean) {
    input.value = "";
    reset();
    error("Please use one link at a time.");
    return;
  }
  input.value = clean;
  reset();
  if (run) submit();
  else input.focus();
}

async function readFile(files) {
  input.value = "";
  reset();
  const id = revision;
  if (files.length !== 1 || !/\.txt$/i.test(files[0].name) || files[0].size > 32768) {
    error("Choose one .txt file up to 32 KB containing a single link.");
    return;
  }
  try {
    const text = await files[0].text();
    if (revision === id) putText(text, true);
  } catch {
    if (revision === id) error("Could not read this file. Try pasting the link.");
  }
}

input.addEventListener("input", reset);
input.addEventListener("paste", e => {
  if (/[\n\r\t]/.test(e.clipboardData.getData("text/plain"))) {
    e.preventDefault();
    putText(e.clipboardData.getData("text/plain"), false);
  }
});
$("scanner").addEventListener("submit", e => { e.preventDefault(); submit(); });
$("paste").onclick = async () => {
  try {
    putText(await navigator.clipboard.readText(), false);
  } catch {
    input.focus();
    error("Clipboard access is unavailable. Paste directly into the field.");
  }
};
$("clearBtn").onclick = () => { input.value = ""; reset(); input.focus(); };
$("uploadBtn").onclick = () => $("file").click();
$("file").onchange = e => {
  if (e.target.files.length) readFile(e.target.files);
  e.target.value = "";
};
document.addEventListener("dragover", e => {
  e.preventDefault();
  $("scanner").classList.add("drag");
});
document.addEventListener("dragleave", e => {
  if (!e.relatedTarget) $("scanner").classList.remove("drag");
});
document.addEventListener("drop", e => {
  e.preventDefault();
  $("scanner").classList.remove("drag");
  if (e.dataTransfer.files.length) readFile(e.dataTransfer.files);
  else putText(e.dataTransfer.getData("text/plain"), false);
});
samples.forEach(button => button.onclick = () => {
  input.value = "";
  scan({sample: button.dataset.sample});
});
$("copyBtn").onclick = async () => {
  if (!current) return;
  const {label, score, signals, sample} = current;
  const text = [
    "Linkscope " + (sample ? "example " + sample : "scan"),
    displayLabel(label) + " · Phishing confidence " + score + "/100 (rule points, not a probability)",
    ...signals.map(s => s.title + " (+" + s.points + ") — " + s.why),
    advice[label].join(" ")
  ].join("\n");
  const caption = $("copyBtn").querySelector("span");
  try {
    await navigator.clipboard.writeText(text);
    caption.textContent = "Copied";
    $("live").textContent = "Report copied without the original link.";
  } catch {
    caption.textContent = "Copy failed";
    $("live").textContent = "Clipboard unavailable.";
  }
  $("notice").textContent = $("live").textContent;
  $("notice").hidden = false;
  clearTimeout(feedbackTimer);
  feedbackTimer = setTimeout(() => {
    caption.textContent = "Copy report";
    $("notice").hidden = true;
  }, 2200);
};
for (const id of ["how", "aboutScore", "research"]) {
  $(id).onclick = () => {
    guide.showModal();
    guide.scrollTop = id === "research" ? guide.scrollHeight : 0;
  };
}
$("close").onclick = () => guide.close();
guide.onclick = e => {
  const box = guide.getBoundingClientRect();
  if (e.clientX < box.left || e.clientX > box.right || e.clientY < box.top || e.clientY > box.bottom) guide.close();
};
if (input.value) reset();
else scan({sample: "phishing"}, true);
