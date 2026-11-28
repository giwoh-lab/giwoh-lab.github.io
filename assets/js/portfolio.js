(() => {
  const themeButton = document.getElementById('theme-toggle');
  const theme = window.Theme;

  if (theme && theme.isToggleable) {
    const syncThemeButton = () => {
      themeButton.setAttribute('aria-pressed', String(theme.isDark));
    };
    const refreshTheme = () => {
      theme.update(theme.isSystemTheme ? theme.Mode.SYSTEM : theme.resolvedTheme);
      syncThemeButton();
    };

    themeButton.addEventListener('click', () => {
      theme.update(theme.isDark ? theme.Mode.LIGHT : theme.Mode.DARK);
      syncThemeButton();
    });
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', syncThemeButton);
    window.addEventListener('pageshow', (event) => {
      if (event.persisted) refreshTheme();
    });
    window.addEventListener('storage', (event) => {
      if (event.key === 'theme' || event.key === null) refreshTheme();
    });
    syncThemeButton();
    themeButton.hidden = false;
  } else {
    themeButton.hidden = true;
  }

  const copyButton = document.getElementById('copy-email');
  const emailStatus = document.getElementById('email-status');
  let statusTimer;

  copyButton.addEventListener('click', async () => {
    clearTimeout(statusTimer);
    const email = copyButton.dataset.email;
    try {
      await navigator.clipboard.writeText(email);
      emailStatus.textContent = 'Email copied.';
      statusTimer = window.setTimeout(() => { emailStatus.textContent = ''; }, 3000);
    } catch {
      emailStatus.textContent = email;
    }
  });
  copyButton.hidden = false;

  const dialog = document.getElementById('commands-dialog');
  const openButton = document.getElementById('commands-open');
  const closeButton = document.getElementById('commands-close');
  const filter = document.getElementById('commands-filter');
  const empty = document.getElementById('commands-empty');
  const links = Array.from(document.querySelectorAll('#commands-list a[href]'));
  let opener;

  function filterCommands() {
    const query = filter.value.trim().toLowerCase();
    for (const link of links) {
      link.closest('li').hidden = !link.textContent.toLowerCase().includes(query);
    }
    empty.hidden = links.some((link) => !link.closest('li').hidden);
  }

  function openCommands() {
    opener = document.activeElement === document.body ? openButton : document.activeElement;
    filter.value = '';
    filterCommands();
    dialog.showModal();
    filter.focus();
  }

  openButton.addEventListener('click', openCommands);
  openButton.hidden = false;
  closeButton.addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', () => opener?.focus());
  filter.addEventListener('input', filterCommands);
  document.getElementById('commands-list').addEventListener('click', (event) => {
    if (event.target.closest('a[href]')) dialog.close();
  });

  document.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
      event.preventDefault();
      if (event.repeat) return;
      if (dialog.open) dialog.close();
      else openCommands();
    }
  });

  dialog.addEventListener('keydown', (event) => {
    if (!['ArrowDown', 'ArrowUp', 'Enter'].includes(event.key)) return;
    const visible = links.filter((link) => !link.closest('li').hidden);
    if (!visible.length) return;

    if (event.key === 'Enter') {
      if (event.target === filter) {
        event.preventDefault();
        visible[0].click();
      }
      return;
    }

    event.preventDefault();
    const index = visible.indexOf(document.activeElement);
    if (event.key === 'ArrowDown') {
      visible[(index + 1) % visible.length].focus();
    } else {
      visible[index <= 0 ? visible.length - 1 : index - 1].focus();
    }
  });
})();
