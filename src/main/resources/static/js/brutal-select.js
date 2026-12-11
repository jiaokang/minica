/*
 * MiniCA — brutalist <select> replacement.
 *
 * A native <select> popup is drawn by the browser/OS and cannot be styled, so the
 * real <select> stays in the DOM (hidden) for form submission and for
 * `document.getElementById(...).value`, while a themed button + listbox is
 * rendered next to it.
 *
 * Progressive enhancement: without this script the native select is still styled
 * by the fallback rules in /css/minica.css and works as before.
 */
(function () {
  'use strict';

  var instances = [];
  var openInstance = null;
  var uid = 0;

  function closeOpen() {
    var current = openInstance;
    openInstance = null;
    if (current) current.close();
  }

  function BrutalSelect(select) {
    this.select = select;
    this.id = 'bsel-' + (++uid);
    this.isOpen = false;
    this.activeIndex = Math.max(0, select.selectedIndex);

    this.root = document.createElement('div');
    this.root.className = 'bsel';
    this.root.setAttribute('data-open', 'false');

    this.trigger = document.createElement('button');
    this.trigger.type = 'button';
    this.trigger.className = 'bsel-trigger';
    this.trigger.setAttribute('aria-haspopup', 'listbox');
    this.trigger.setAttribute('aria-expanded', 'false');
    if (select.id) this.trigger.id = select.id + '-trigger';
    if (select.disabled) this.trigger.disabled = true;

    this.labelEl = document.createElement('span');
    this.labelEl.className = 'bsel-label';

    var arrow = document.createElement('span');
    arrow.className = 'bsel-arrow';
    arrow.setAttribute('aria-hidden', 'true');

    this.trigger.appendChild(this.labelEl);
    this.trigger.appendChild(arrow);

    this.panel = document.createElement('ul');
    this.panel.className = 'bsel-panel';
    this.panel.id = this.id + '-panel';
    this.panel.setAttribute('role', 'listbox');
    this.panel.hidden = true;

    this.root.appendChild(this.trigger);
    this.root.appendChild(this.panel);
    select.parentNode.insertBefore(this.root, select.nextSibling);

    select.classList.add('bsel-native');
    select.setAttribute('tabindex', '-1');
    this.trigger.setAttribute('aria-controls', this.panel.id);

    this.buildOptions();
    this.syncFromSelect();

    // Bound once so add/removeEventListener see the same reference
    this.onDocPointerDown = this.onDocPointerDown.bind(this);
    this.onDocKeyDown = this.onDocKeyDown.bind(this);
    this.onWindowScroll = this.onWindowScroll.bind(this);

    this.trigger.addEventListener('click', this.onTriggerClick.bind(this));
    this.trigger.addEventListener('keydown', this.onKeyDown.bind(this));
    this.panel.addEventListener('click', this.onPanelClick.bind(this));
    this.select.addEventListener('change', this.syncFromSelect.bind(this));
    window.addEventListener('resize', function () { closeOpen(); });
  }

  BrutalSelect.prototype.buildOptions = function () {
    this.panel.innerHTML = '';
    this.items = [];
    var self = this;
    Array.prototype.forEach.call(this.select.options, function (opt, index) {
      var li = document.createElement('li');
      li.className = 'bsel-option';
      li.id = self.id + '-opt-' + index;
      li.setAttribute('role', 'option');
      li.setAttribute('data-index', String(index));
      li.setAttribute('data-value', opt.value);
      li.setAttribute('aria-selected', String(index === self.select.selectedIndex));
      li.textContent = (opt.textContent || '').trim();
      self.panel.appendChild(li);
      self.items.push(li);
    });
  };

  BrutalSelect.prototype.syncFromSelect = function () {
    var index = this.select.selectedIndex;
    var opt = this.select.options[index];
    this.labelEl.textContent = opt ? (opt.textContent || '').trim() : '';
    for (var i = 0; i < this.items.length; i++) {
      this.items[i].setAttribute('aria-selected', String(i === index));
    }
    this.activeIndex = index < 0 ? 0 : index;
    this.applyActive();
  };

  BrutalSelect.prototype.applyActive = function () {
    if (!this.items || !this.items.length) return;
    var index = Math.min(Math.max(this.activeIndex, 0), this.items.length - 1);
    this.activeIndex = index;
    for (var i = 0; i < this.items.length; i++) {
      this.items[i].setAttribute('data-active', String(i === index));
    }
    this.trigger.setAttribute('aria-activedescendant', this.items[index].id);
  };

  BrutalSelect.prototype.moveActive = function (delta) {
    if (!this.items.length) return;
    var next = this.activeIndex + delta;
    if (next < 0) next = this.items.length - 1;
    if (next >= this.items.length) next = 0;
    this.activeIndex = next;
    this.applyActive();
    this.scrollActiveIntoView();
  };

  BrutalSelect.prototype.scrollActiveIntoView = function () {
    var active = this.items[this.activeIndex];
    if (!active) return;
    var panelRect = this.panel.getBoundingClientRect();
    var itemRect = active.getBoundingClientRect();
    if (itemRect.top < panelRect.top) {
      this.panel.scrollTop -= (panelRect.top - itemRect.top);
    } else if (itemRect.bottom > panelRect.bottom) {
      this.panel.scrollTop += (itemRect.bottom - panelRect.bottom);
    }
  };

  BrutalSelect.prototype.open = function () {
    if (this.isOpen || this.select.disabled) return;
    closeOpen();
    openInstance = this;
    this.isOpen = true;
    this.root.setAttribute('data-open', 'true');
    this.trigger.setAttribute('aria-expanded', 'true');
    this.panel.hidden = false;

    this.activeIndex = Math.max(0, this.select.selectedIndex);
    this.applyActive();
    this.position();

    document.addEventListener('pointerdown', this.onDocPointerDown);
    document.addEventListener('keydown', this.onDocKeyDown);
    window.addEventListener('scroll', this.onWindowScroll, true);
  };

  BrutalSelect.prototype.close = function () {
    if (!this.isOpen) return;
    this.isOpen = false;
    if (openInstance === this) openInstance = null;
    this.root.setAttribute('data-open', 'false');
    this.trigger.setAttribute('aria-expanded', 'false');
    this.trigger.removeAttribute('aria-activedescendant');
    this.panel.hidden = true;
    this.panel.classList.remove('bsel-panel--up');

    document.removeEventListener('pointerdown', this.onDocPointerDown);
    document.removeEventListener('keydown', this.onDocKeyDown);
    window.removeEventListener('scroll', this.onWindowScroll, true);
  };

  BrutalSelect.prototype.position = function () {
    var rect = this.trigger.getBoundingClientRect();
    var panelHeight = Math.min(this.panel.scrollHeight || 0, 280);
    var spaceBelow = window.innerHeight - rect.bottom;
    var flipUp = spaceBelow < panelHeight + 16 && rect.top > spaceBelow;
    this.panel.classList.toggle('bsel-panel--up', flipUp);
  };

  BrutalSelect.prototype.choose = function (index) {
    var opt = this.select.options[index];
    if (!opt) return;
    this.select.selectedIndex = index;
    this.select.value = opt.value;
    this.select.dispatchEvent(new Event('change', { bubbles: true }));
    this.syncFromSelect();
    this.close();
    this.trigger.focus();
  };

  BrutalSelect.prototype.onTriggerClick = function (event) {
    event.preventDefault();
    if (this.isOpen) {
      this.close();
    } else {
      this.open();
    }
  };

  BrutalSelect.prototype.onPanelClick = function (event) {
    var option = event.target.closest ? event.target.closest('.bsel-option') : null;
    if (!option) return;
    this.choose(parseInt(option.getAttribute('data-index'), 10));
  };

  BrutalSelect.prototype.onKeyDown = function (event) {
    var key = event.key;

    if (!this.isOpen) {
      if (key === 'ArrowDown' || key === 'ArrowUp' || key === 'Enter' || key === ' ' || key === 'Spacebar') {
        event.preventDefault();
        this.open();
      }
      return;
    }

    if (key === 'ArrowDown') {
      event.preventDefault();
      this.moveActive(1);
    } else if (key === 'ArrowUp') {
      event.preventDefault();
      this.moveActive(-1);
    } else if (key === 'Home') {
      event.preventDefault();
      this.activeIndex = 0;
      this.applyActive();
      this.scrollActiveIntoView();
    } else if (key === 'End') {
      event.preventDefault();
      this.activeIndex = this.items.length - 1;
      this.applyActive();
      this.scrollActiveIntoView();
    } else if (key === 'Enter' || key === ' ' || key === 'Spacebar') {
      event.preventDefault();
      this.choose(this.activeIndex);
    } else if (key === 'Escape') {
      event.preventDefault();
      this.close();
      this.trigger.focus();
    } else if (key === 'Tab') {
      this.close();
    }
  };

  BrutalSelect.prototype.onDocPointerDown = function (event) {
    if (!this.root.contains(event.target)) this.close();
  };

  BrutalSelect.prototype.onDocKeyDown = function (event) {
    if (event.key === 'Escape') this.close();
  };

  BrutalSelect.prototype.onWindowScroll = function (event) {
    // Scrolling inside the panel itself must not close it
    if (this.panel.contains(event.target)) return;
    this.close();
  };

  function init() {
    var selects = document.querySelectorAll('select.input-field:not(.bsel-native)');
    Array.prototype.forEach.call(selects, function (select) {
      instances.push(new BrutalSelect(select));
    });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
