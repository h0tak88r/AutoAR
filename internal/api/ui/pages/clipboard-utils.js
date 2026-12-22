(() => {
 // text may be a promise. Safari lets a page write only in the first seconds after
 // the click, so what takes longer to load goes to the clipboard as the promise.
 async function copyToClipboard(text) {
 if (text && text.then) {
 try {
 await navigator.clipboard.write([new ClipboardItem({ 'text/plain': text.then((t) => new Blob([t], { type: 'text/plain' })) })]);
 return;
 } catch (e) { /* fallback below */ }
 text = await text;
 }
 if (navigator.clipboard && navigator.clipboard.writeText) {
 try {
 await navigator.clipboard.writeText(text);
 return;
 } catch (e) { /* fallback below */ }
 }

 const textArea = document.createElement('textarea');
 textArea.value = text;
 textArea.style.position = 'fixed';
 textArea.style.top = '0';
 textArea.style.left = '0';
 textArea.style.opacity = '0';
 document.body.appendChild(textArea);
 textArea.focus();
 textArea.select();
 try {
 const successful = document.execCommand('copy');
 if (!successful) throw new Error('execCommand returned false');
 } finally {
 document.body.removeChild(textArea);
 }
 }

 window.ClipboardUtilsPage = {
 copyToClipboard,
 };
})();
