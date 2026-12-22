// Opens a clicked screenshot enlarged in a dialog. Written by tool/showcase.py.
(() => {
  let dialog;
  const open = (link) => {
    if (!dialog) {
      dialog = document.createElement('dialog');
      dialog.className = 'zoom';
      dialog.addEventListener('click', () => dialog.close());
      document.body.append(dialog);
    }
    const picture = link.querySelector('picture').cloneNode(true);
    const img = picture.querySelector('img');
    img.removeAttribute('loading');
    img.removeAttribute('fetchpriority');
    img.removeAttribute('class');
    const close = document.createElement('button');
    close.type = 'button';
    close.textContent = 'Close';
    dialog.setAttribute('aria-label', img.alt);
    dialog.replaceChildren(picture, close);
    dialog.showModal();
    close.focus();
  };
  document.addEventListener('click', (event) => {
    const link = event.target.closest('a.shot');
    if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    if (typeof HTMLDialogElement !== 'function') return;
    event.preventDefault();
    open(link);
  });
})();
