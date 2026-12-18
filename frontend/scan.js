const form = document.getElementById("check-form");
const input = document.getElementById("ioc-input");
const checkBtn = document.getElementById("check-btn");
const btnText = checkBtn.querySelector(".btn-text");
const btnLoader = checkBtn.querySelector(".btn-loader");
const errorMsg = document.getElementById("input-error");

const dropzone = document.getElementById("file-dropzone");
const filePicker = document.getElementById("file-picker");
const dropzoneStatus = document.getElementById("dropzone-status");

function showError(msg) {
  errorMsg.textContent = msg;
  errorMsg.classList.remove("hidden");
}

function clearError() {
  errorMsg.textContent = "";
  errorMsg.classList.add("hidden");
}

function setLoading(loading) {
  checkBtn.disabled = loading;
  btnText.classList.toggle("hidden", loading);
  btnLoader.classList.toggle("hidden", !loading);
}

async function runCheck(indicator) {
  clearError();
  const trimmed = (indicator || "").trim();
  if (!trimmed) {
    showError("Please enter an IP address or SHA-256 hash.");
    return;
  }

  setLoading(true);
  try {
    const hash = /^[a-f0-9]{64}$/i.test(trimmed);
    if (!hash && !/^[0-9a-f:.]+$/i.test(trimmed)) {
      return showError("Enter a valid IP address or SHA-256 hash.");
    }
    const path = hash ? "/scan/hash/" : "/check/ip/";
    const res = await fetch(API + path + encodeURIComponent(trimmed), {method: hash ? "POST" : "GET"});
    const data = await res.json();
    if (!res.ok) {
      showError(data.detail || "Invalid indicator.");
      return;
    }

    sessionStorage.setItem("viperintel_latest_report", JSON.stringify(data));
    window.location.href = "/analyzed.html";
  } catch {
    showError("Could not reach the FastAPI backend. Is uvicorn running?");
  } finally {
    setLoading(false);
  }
}

async function hashFileLocally(file) {
  if (!file) return;
  clearError();
  dropzoneStatus.textContent = `Hashing "${file.name}" locally on your device...`;
  try {
    const buffer = await file.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", buffer);
    const hex = Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    input.value = hex;
    dropzoneStatus.textContent = `Computed SHA-256 for "${file.name}" locally (file was not uploaded).`;
  } catch {
    showError("Could not compute SHA-256 hash in this browser.");
  }
}

form.addEventListener("submit", (e) => {
  e.preventDefault();
  runCheck(input.value);
});

document.querySelectorAll(".sample-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    input.value = chip.dataset.sample;
    runCheck(chip.dataset.sample);
  });
});

dropzone.addEventListener("click", () => filePicker.click());
dropzone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    filePicker.click();
  }
});
filePicker.addEventListener("change", (e) => hashFileLocally(e.target.files[0]));

dropzone.addEventListener("dragover", (e) => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files.length) hashFileLocally(e.dataTransfer.files[0]);
});

const prefillIoc = new URLSearchParams(window.location.search).get("ioc");
if (prefillIoc) {
  input.value = prefillIoc;
  input.focus();
}
