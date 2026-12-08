// Align the independent glass texture across the hero without painting its background.
(() => {
  const hero = document.querySelector('.home-hero-background');
  if (!hero) return;
  const tiles = [...hero.querySelectorAll('.menu-grid > .menu-item')];
  if (!tiles.length) return;
  const imageValue = getComputedStyle(tiles[0]).getPropertyValue('--tile-glass-image');
  const imageUrl = imageValue.trim().match(/^url\(["']?(.*?)["']?\)$/);
  if (!imageUrl) return;

  const image = new Image();
  const svgNS = 'http://www.w3.org/2000/svg';
  const filters = document.createElementNS(svgNS, 'svg');
  filters.setAttribute('width', '0');
  filters.setAttribute('height', '0');
  filters.setAttribute('aria-hidden', 'true');
  filters.style.position = 'absolute';
  const defs = document.createElementNS(svgNS, 'defs');
  filters.append(defs);
  hero.append(filters);
  const filterSizes = new WeakMap();

  const refract = (tile, index) => {
    const width = tile.clientWidth + 24;
    const height = tile.clientHeight + 24;
    const radius = parseFloat(getComputedStyle(tile).borderTopLeftRadius) || 16;
    const key = `${width}:${height}:${radius}`;
    if (filterSizes.get(tile) === key) return;
    filterSizes.set(tile, key);
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const context = canvas.getContext('2d');
    const pixels = context.createImageData(width, height);
    // A neutral center and curved displacement at the rounded glass edge.
    for (let y = 0; y < height; y++) {
      for (let x = 0; x < width; x++) {
        const dx = x - width / 2;
        const dy = y - height / 2;
        const qx = Math.abs(dx) - (tile.clientWidth / 2 - radius);
        const qy = Math.abs(dy) - (tile.clientHeight / 2 - radius);
        const ax = Math.max(qx, 0);
        const ay = Math.max(qy, 0);
        const length = Math.hypot(ax, ay);
        const distance = length + Math.min(Math.max(qx, qy), 0) - radius;
        const bend = Math.exp(-Math.pow((distance + 4) / 8, 2));
        const nx = length ? ax / length : (qx > qy ? 1 : 0);
        const ny = length ? ay / length : (qy >= qx ? 1 : 0);
        const offset = (y * width + x) * 4;
        pixels.data[offset] = 128 - Math.sign(dx) * nx * bend * 110;
        pixels.data[offset + 1] = 128 - Math.sign(dy) * ny * bend * 110;
        pixels.data[offset + 2] = 128;
        pixels.data[offset + 3] = 255;
      }
    }
    context.putImageData(pixels, 0, 0);
    const id = `home-glass-refraction-${index}`;
    defs.querySelector(`#${id}`)?.remove();
    const filter = document.createElementNS(svgNS, 'filter');
    filter.id = id;
    filter.setAttribute('x', '0%');
    filter.setAttribute('y', '0%');
    filter.setAttribute('width', '100%');
    filter.setAttribute('height', '100%');
    filter.setAttribute('color-interpolation-filters', 'sRGB');
    const map = document.createElementNS(svgNS, 'feImage');
    map.setAttribute('href', canvas.toDataURL());
    map.setAttribute('result', 'lens');
    const displacement = document.createElementNS(svgNS, 'feDisplacementMap');
    displacement.setAttribute('in', 'SourceGraphic');
    displacement.setAttribute('in2', 'lens');
    displacement.setAttribute('scale', '24');
    displacement.setAttribute('xChannelSelector', 'R');
    displacement.setAttribute('yChannelSelector', 'G');
    filter.append(map, displacement);
    defs.append(filter);
    tile.style.setProperty('--glass-refraction', `url(#${id}) blur(1.4px)`);
  };
  let frame;
  const update = () => {
    if (!image.naturalWidth) return;
    const bounds = hero.getBoundingClientRect();
    const scale = Math.max(bounds.width / image.naturalWidth, bounds.height / image.naturalHeight);
    const width = image.naturalWidth * scale;
    const height = image.naturalHeight * scale;
    const imageLeft = (bounds.width - width) / 2;
    const imageTop = (bounds.height - height) / 2;

    tiles.forEach((tile, index) => {
      refract(tile, index);
      // Layout offsets exclude the hover wobble, keeping the texture stable.
      let left = 0;
      let top = 0;
      for (let element = tile; element; element = element.offsetParent) {
        left += element.offsetLeft;
        top += element.offsetTop;
      }
      const x = imageLeft - (left - bounds.left - window.scrollX) + 12 - tile.clientLeft;
      const y = imageTop - (top - bounds.top - window.scrollY) + 12 - tile.clientTop;
      tile.style.setProperty('--glass-image-size', `${width}px ${height}px`);
      tile.style.setProperty('--glass-image-position', `${x}px ${y}px`);
    });
  };
  const schedule = () => {
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(update);
  };

  image.addEventListener('load', schedule, { once: true });
  image.src = imageUrl[1];
  const observer = new ResizeObserver(schedule);
  [hero, hero.querySelector('.content'), hero.querySelector('.menu-grid'), ...tiles]
    .filter(Boolean).forEach(element => observer.observe(element));
  window.addEventListener('resize', schedule, { passive: true });
  document.fonts.ready.then(schedule);
})();
