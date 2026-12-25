// The search field of log and catalog, with a round X to clear it as in iOS. The X shows only while there is text
// (log.css, through :placeholder-shown, so it also works when code fills the field).
export function searchField({ el, placeholder, label, onInput, onClear }) {
  const input = el('input', { type: 'search', placeholder, 'aria-label': label,
    autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', spellcheck: 'false', enterkeyhint: 'search', maxlength: '200' });
  const clear = el('button', { type: 'button', class: 'clear', 'aria-label': 'Clear search', onclick: () => {
    // With a keyboard, the focus would otherwise be on a button that is about to disappear.
    if (document.activeElement === clear) input.focus();
    input.value = '';
    onClear();
  } });
  // The tap does not move the focus: an open on-screen keyboard stays open, a closed one closed.
  clear.addEventListener('mousedown', (e) => e.preventDefault());
  input.addEventListener('input', onInput);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') input.blur(); });
  return { node: el('div', { class: 'search' }, input, clear), input };
}
