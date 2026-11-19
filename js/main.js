import { scheme } from './scheme.js';
import lamport, { lamportGrid } from './schemes/lamport.js';
import wots, { wotsCChains, wotsChains } from './schemes/wots.js';
import xmss, { xmssTree } from './schemes/xmss.js';
import xmssMt, { xmssMtTree } from './schemes/xmss-mt.js';
import fxmss, { fxmssTree } from './schemes/fxmss.js';
import fors, { forsForest } from './schemes/fors.js';
import porsFp, { porsTree } from './schemes/pors-fp.js';
import hgWots, { hgWotsLeaf } from './schemes/hg-wots.js';
import haggrid, { hagGridLeaf } from './schemes/haggrid.js';
import hgt, { hgtTree } from './schemes/hgt.js';
import sphincs, { sphincsDiagram } from './schemes/sphincs.js';
import shrincs, { shrincsDiagram } from './schemes/shrincs.js';
import shrimps, { shrimpsDiagram } from './schemes/shrimps.js';

const schemes = {
  lamport,
  wots,
  xmss,
  'xmss-mt': xmssMt,
  fxmss,
  fors,
  'pors-fp': porsFp,
  'hg-wots': hgWots,
  haggrid,
  hgt,
  sphincs,
  shrincs,
  shrimps,
};

// Fill panel placeholders from their <template> before Alpine walks the DOM.
// This module loads before the deferred Alpine script.
for (const el of document.querySelectorAll('[data-template]')) {
  el.append(document.getElementById(el.dataset.template).content.cloneNode(true));
}

document.addEventListener('alpine:init', () => {
  // Typesets text containing \( \) math with KaTeX whenever the value changes.
  Alpine.directive('katex', (el, { expression }, { evaluateLater, effect }) => {
    const get = evaluateLater(expression);
    effect(() =>
      get((value) => {
        el.textContent = value ?? '';
        renderMathInElement(el);
      }),
    );
  });

  Alpine.data('scheme', (id) => scheme(schemes[id]));
  Alpine.data('lamportGrid', lamportGrid);
  Alpine.data('wotsChains', wotsChains);
  Alpine.data('wotsCChains', wotsCChains);
  Alpine.data('xmssTree', xmssTree);
  Alpine.data('xmssMtTree', xmssMtTree);
  Alpine.data('fxmssTree', fxmssTree);
  Alpine.data('forsForest', forsForest);
  Alpine.data('porsTree', porsTree);
  Alpine.data('hgWotsLeaf', hgWotsLeaf);
  Alpine.data('hagGridLeaf', hagGridLeaf);
  Alpine.data('hgtTree', hgtTree);
  Alpine.data('sphincsDiagram', sphincsDiagram);
  Alpine.data('shrincsDiagram', shrincsDiagram);
  Alpine.data('shrimpsDiagram', shrimpsDiagram);
});
