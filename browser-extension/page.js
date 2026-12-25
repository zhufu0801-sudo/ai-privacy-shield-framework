// The two things the extension ever does in a web page, each only when a button in the
// panel is pressed. They run inside the page, so they must not use anything outside themselves.

// Puts checked text into the page's (empty) input box. The person presses send themselves.
async function putIntoPage(text) {
  const editable = el => !!el && !el.readOnly && !el.disabled &&
    (el.tagName === "TEXTAREA" || el.isContentEditable);
  const visible = el => { const box = el.getBoundingClientRect(); return box.width > 0 && box.height > 0; };
  let input = editable(document.activeElement) ? document.activeElement : null;
  if (!input) {
    const found = [...document.querySelectorAll("textarea, [contenteditable]")]
      .filter(el => editable(el) && visible(el));
    input = found[found.length - 1] || null;
  }
  if (!input) return {ok: false, reason: "NO_INPUT"};
  const content = () => (input.tagName === "TEXTAREA" ? input.value : input.innerText);
  const squeeze = value => value.replace(/\s+/g, "");
  // Text already in the box was not checked: it must not ride along.
  if (squeeze(content())) return {ok: false, reason: "NOT_EMPTY"};
  input.focus();
  if (input.tagName === "TEXTAREA") {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value").set.call(input, text);
    input.dispatchEvent(new InputEvent("input", {bubbles: true, inputType: "insertFromPaste", data: text}));
  } else {
    const data = new DataTransfer();
    data.setData("text/plain", text);
    const paste = new ClipboardEvent("paste", {clipboardData: data, bubbles: true, cancelable: true});
    // An editor that handles pasting itself cancels the event; otherwise insert as typed text.
    if (input.dispatchEvent(paste)) document.execCommand("insertText", false, text);
  }
  await new Promise(done => setTimeout(done, 250));
  return squeeze(content()) === squeeze(text) ? {ok: true} : {ok: false, reason: "NOT_SAME"};
}

// The text the person has selected in the page (an answer), nothing else.
function selectedText() {
  return String(window.getSelection() || "").slice(0, 200000);
}

if (typeof module !== "undefined") module.exports = {putIntoPage, selectedText};
