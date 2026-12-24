const searchInput = document.querySelector('#game-search');
const filterButtons = [...document.querySelectorAll('[data-filter]')];
const gameCards = [...document.querySelectorAll('.game-card')];
const resultCount = document.querySelector('#result-count');
const emptyState = document.querySelector('#empty-state');
const run3Window = document.querySelector('#run3-window');
const run3Frame = document.querySelector('#run3-frame');
const run3Title = document.querySelector('#run3-title');
const run3Volume = document.querySelector('#run3-volume');
const run3VolumeValue = document.querySelector('#run3-volume-value');
const run3Mute = document.querySelector('#run3-mute');
const run3Fullscreen = document.querySelector('#run3-fullscreen');
const run3Status = document.querySelector('#run3-status');
let activeCategory = 'all';
let previousVolume = Number(run3Volume.value);

function updateLibrary() {
  const query = searchInput.value.trim().toLowerCase();
  let visibleCount = 0;

  for (const card of gameCards) {
    const matchesCategory = activeCategory === 'all' || card.dataset.category === activeCategory;
    const matchesSearch = card.textContent.toLowerCase().includes(query);
    const isVisible = matchesCategory && matchesSearch;
    card.hidden = !isVisible;
    if (isVisible) visibleCount += 1;
  }

  resultCount.textContent = `${visibleCount} ${visibleCount === 1 ? 'game' : 'games'}`;
  emptyState.hidden = visibleCount > 0;
}

searchInput.addEventListener('input', updateLibrary);

for (const button of filterButtons) {
  button.addEventListener('click', () => {
    activeCategory = button.dataset.filter;
    for (const filterButton of filterButtons) {
      const isActive = filterButton === button;
      filterButton.classList.toggle('is-active', isActive);
      filterButton.setAttribute('aria-pressed', String(isActive));
    }
    updateLibrary();
  });
}

function applyRun3Volume() {
  const volume = Number(run3Volume.value) / 100;
  const gameWindow = run3Frame.contentWindow;

  if (gameWindow.Howler && typeof gameWindow.Howler.volume === 'function') {
    gameWindow.Howler.volume(volume);
  }
  for (const media of gameWindow.document.querySelectorAll('audio, video')) {
    media.volume = volume;
    media.muted = volume === 0;
  }

  run3VolumeValue.textContent = `${run3Volume.value}%`;
  run3Mute.textContent = volume === 0 ? 'Unmute' : 'Mute';
  run3Mute.setAttribute('aria-pressed', String(volume === 0));
}

function openGame(title, source, hasVolumeControl) {
  run3Title.textContent = title;
  run3Frame.title = title;
  run3Window.classList.toggle('is-eaglercraft', title === 'Eaglercraft 26.3');
  run3Window.classList.toggle('is-geometry-dash', title === 'Geometry Dash');
  run3Volume.closest('.volume-control').hidden = !hasVolumeControl;
  run3Mute.hidden = !hasVolumeControl;
  run3Status.textContent = '';
  run3Frame.src = source;
  run3Window.showModal();
}

document.querySelector('#open-run3').addEventListener('click', () => {
  openGame('Run 3', '/games/run3/', true);
});

document.querySelector('#open-eaglercraft').addEventListener('click', () => {
  openGame('Eaglercraft 26.3', '/games/eaglercraft-26.3.html', false);
});

document.querySelector('#open-geometry-dash').addEventListener('click', () => {
  openGame('Geometry Dash', '/games/geometry-dash.html?sw=0', false);
});

run3Frame.addEventListener('load', () => {
  if (run3Window.open) run3Frame.focus();
  applyRun3Volume();
});
run3Frame.addEventListener('load', () => {
  window.setTimeout(applyRun3Volume, 1500);
  window.setTimeout(applyRun3Volume, 5000);
});
run3Volume.addEventListener('input', () => {
  if (Number(run3Volume.value) > 0) previousVolume = Number(run3Volume.value);
  applyRun3Volume();
});
run3Mute.addEventListener('click', () => {
  run3Volume.value = Number(run3Volume.value) === 0 ? String(previousVolume) : '0';
  applyRun3Volume();
});

run3Fullscreen.addEventListener('click', async () => {
  try {
    if (document.fullscreenElement === run3Frame) {
      await document.exitFullscreen();
    } else {
      await run3Frame.requestFullscreen();
    }
    run3Status.textContent = '';
  } catch (error) {
    run3Status.textContent = `Fullscreen unavailable: ${error.message}`;
  }
});

document.addEventListener('fullscreenchange', () => {
  run3Fullscreen.textContent = document.fullscreenElement === run3Frame
    ? 'Exit fullscreen'
    : 'Fullscreen';
});

document.querySelector('#close-run3').addEventListener('click', () => {
  run3Window.close();
});

run3Window.addEventListener('close', () => {
  run3Frame.src = 'about:blank';
});
