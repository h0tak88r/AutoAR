(() => {
 function esc(s) {
 if (s == null) return '';
 return String(s)
 .replace(/&/g, '&amp;')
 .replace(/</g, '&lt;')
 .replace(/>/g, '&gt;')
 .replace(/"/g, '&quot;')
 .replace(/'/g, '&#39;');
 }

 function escAttr(s) {
 if (s == null) return '';
 return String(s)
 .replace(/&/g, '&amp;')
 .replace(/"/g, '&quot;')
 .replace(/</g, '&lt;');
 }

 window.esc = esc;
 window.escAttr = escAttr;
 window.HtmlEscapePage = {
 esc,
 escAttr,
 };
})();
