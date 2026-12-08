// Brief water-impact feedback, followed by the link's normal click behavior.
(() => {
  const tiles = document.querySelectorAll('.right-section .menu-grid > a.menu-item');
  const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
  let pendingTile = null;
  let timer;
  let followingLink = false;

  const reset = () => {
    clearTimeout(timer);
    pendingTile?.classList.remove('is-impacting');
    pendingTile?.style.removeProperty('--tile-impact-start');
    pendingTile = null;
  };

  tiles.forEach(tile => {
    tile.addEventListener('click', event => {
      if (followingLink || event.defaultPrevented || event.button !== 0 ||
          event.metaKey || event.ctrlKey || event.shiftKey || event.altKey ||
          tile.hasAttribute('download') ||
          (tile.target && tile.target !== '_self') || reducedMotion.matches) return;

      event.preventDefault();
      if (pendingTile) return;
      pendingTile = tile;
      // Begin from the current hover pose, avoiding a jump during the wobble.
      tile.style.setProperty('--tile-impact-start', getComputedStyle(tile).transform);
      tile.classList.add('is-impacting');
      timer = setTimeout(() => {
        followingLink = true;
        try {
          tile.click();
        } finally {
          followingLink = false;
          reset();
        }
      }, 520);
    });
  });

  // A Back navigation must never restore a depressed or locked button.
  window.addEventListener('pagehide', reset);
  window.addEventListener('pageshow', reset);
})();
