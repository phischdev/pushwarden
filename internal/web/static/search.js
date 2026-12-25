// Suchfeld für Log und Katalog, mit rundem X zum Leeren wie bei iOS. Sichtbar ist das X nur, solange etwas im Feld
// steht (app.css über :placeholder-shown, also auch, wenn der Code das Feld füllt).

// onInput bei jeder Eingabe, onClear sofort beim Leeren.
export function searchField({ el, placeholder, label, onInput, onClear }) {
  const input = el('input', { type: 'search', placeholder, 'aria-label': label,
    autocomplete: 'off', autocorrect: 'off', autocapitalize: 'off', spellcheck: 'false', enterkeyhint: 'search', maxlength: '200' });
  const clear = el('button', { type: 'button', class: 'clear', 'aria-label': 'Clear search', onclick: () => {
    // Per Tastatur bedient, stünde der Fokus sonst auf einem Knopf, der gerade verschwindet.
    if (document.activeElement === clear) input.focus();
    input.value = '';
    onClear();
  } });
  // Der Tipp verschiebt den Fokus nicht: Eine offene Tastatur bleibt offen, eine geschlossene zu.
  clear.addEventListener('mousedown', (e) => e.preventDefault());
  input.addEventListener('input', onInput);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') input.blur(); });
  return { node: el('div', { class: 'search' }, input, clear), input };
}
