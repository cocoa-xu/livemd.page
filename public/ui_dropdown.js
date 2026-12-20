// ============================================================================
// Custom Light/Dark Dropdown Menu (replaces native OS <select>)
// Supports fixed option lists, action menus, and optional custom free-text entry.
// 100% safe DOM node construction (no HTML string injection sinks).
// Styled via livemd.page CSS variables so it adapts to both light and dark themes.
// ============================================================================

const SVG_NS = "http://www.w3.org/2000/svg";
const VIEWPORT_MARGIN = 8;
const MENU_GAP = 6;
const PORTAL_Z_INDEX = "260";
const STYLE_ELEMENT_ID = "livemd-cdd-styles";
const openDropdowns = new Set();

const CDD_CSS = `
.cdd {
  position: relative;
  display: inline-flex;
}
.cdd-trigger {
  display: inline-flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  height: 28px;
  padding: 0 10px;
  background: var(--surface, #ffffff);
  color: var(--text, #0f172a);
  border: 1px solid var(--border, rgba(15, 23, 42, 0.11));
  border-radius: 7px;
  font-family: var(--font-sans, inherit);
  font-size: 12.2px;
  font-weight: 500;
  cursor: pointer;
  white-space: nowrap;
  user-select: none;
  transition: background 0.12s ease, border-color 0.12s ease, color 0.12s ease;
}
.cdd-trigger:hover,
.cdd.open .cdd-trigger {
  background: var(--surface-subtle, #f1f5f9);
  border-color: var(--accent-border, rgba(79, 70, 229, 0.36));
  color: var(--text, #0f172a);
}
.cdd.cdd-ghost .cdd-trigger {
  height: 28px;
  padding: 0 9px;
  background: transparent;
  border-color: transparent;
  color: var(--text-soft, #334155);
}
.cdd.cdd-ghost .cdd-trigger:hover,
.cdd.cdd-ghost.open .cdd-trigger {
  background: var(--surface-hover, rgba(15, 23, 42, 0.06));
  border-color: transparent;
  color: var(--text, #0f172a);
}
.cdd-icon {
  display: inline-flex;
  align-items: center;
  color: var(--muted, #64748b);
  transition: color 0.12s ease;
}
.cdd-trigger:hover .cdd-icon,
.cdd.open .cdd-icon {
  color: var(--text, #0f172a);
}
.cdd-caret {
  color: var(--muted, #64748b);
  flex: none;
  transition: transform 0.14s ease, color 0.12s ease;
}
.cdd.open .cdd-caret {
  transform: rotate(180deg);
  color: var(--text, #0f172a);
}
.cdd-menu {
  position: absolute;
  top: calc(100% + 6px);
  left: 0;
  min-width: 232px;
  padding: 4px;
  background: var(--surface, #ffffff);
  color: var(--text, #0f172a);
  border: 1px solid var(--border, rgba(15, 23, 42, 0.11));
  border-radius: 10px;
  box-shadow: var(--shadow, 0 20px 50px rgba(15, 23, 42, 0.18), 0 4px 14px rgba(15, 23, 42, 0.08));
  z-index: 130;
  animation: livemdCddPop 0.13s cubic-bezier(0.2, 0.8, 0.2, 1);
}
.cdd-menu.hidden {
  display: none !important;
}
.cdd-menu.cdd-menu-portaled {
  position: fixed;
  top: 0;
  left: 0;
  right: auto;
  bottom: auto;
  overflow-y: auto;
  z-index: 260;
}
.cdd.cdd-right .cdd-menu:not(.cdd-menu-portaled) {
  left: auto;
  right: 0;
}
.cdd.cdd-up .cdd-menu:not(.cdd-menu-portaled) {
  top: auto;
  bottom: calc(100% + 6px);
}
.cdd-item {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 7px 9px;
  background: transparent;
  border: none;
  border-radius: 7px;
  color: var(--text, #0f172a);
  font-family: var(--font-sans, inherit);
  font-size: 12.2px;
  text-align: left;
  cursor: pointer;
  transition: background 0.1s ease, color 0.1s ease;
}
.cdd-item:hover,
.cdd-item:focus-visible {
  background: var(--surface-hover, rgba(15, 23, 42, 0.06));
  outline: none;
}
.cdd-item.selected {
  background: var(--accent-soft, rgba(79, 70, 229, 0.11));
  color: var(--accent, #4f46e5);
}
.cdd-item-main {
  display: flex;
  flex-direction: column;
  gap: 1px;
  min-width: 0;
}
.cdd-item-title {
  font-weight: 500;
}
.cdd-item-sub {
  font-size: 10.8px;
  color: var(--muted, #64748b);
}
.cdd-check {
  color: var(--accent, #4f46e5);
  font-size: 12px;
  font-weight: 700;
  flex: none;
}
.cdd-divider {
  height: 1px;
  background: var(--border, rgba(15, 23, 42, 0.11));
  margin: 4px 4px;
}
.cdd-custom-row {
  display: flex;
  gap: 5px;
  padding: 4px 2px 2px;
}
.cdd-custom-input {
  flex: 1;
  min-width: 0;
  height: 26px;
  padding: 0 8px;
  border-radius: 6px;
  border: 1px solid var(--border, rgba(15, 23, 42, 0.11));
  background: var(--surface-subtle, #f1f5f9);
  color: var(--text, #0f172a);
  font-size: 11.5px;
  font-family: var(--font-mono, monospace);
  outline: none;
}
.cdd-custom-input:focus {
  border-color: var(--accent, #4f46e5);
}
.cdd-custom-btn {
  height: 26px;
  padding: 0 10px;
  border-radius: 6px;
  border: none;
  background: var(--accent, #4f46e5);
  color: #ffffff;
  font-family: var(--font-sans, inherit);
  font-size: 11.5px;
  font-weight: 600;
  cursor: pointer;
}
.cdd-custom-btn:hover {
  filter: brightness(1.08);
}
@keyframes livemdCddPop {
  from { opacity: 0; transform: translateY(-3px); }
  to { opacity: 1; transform: translateY(0); }
}
`;

function ensureDropdownStyles() {
  if (typeof document === "undefined" || !document.head) return;
  if (document.getElementById(STYLE_ELEMENT_ID)) return;
  const style = document.createElement("style");
  style.id = STYLE_ELEMENT_ID;
  style.textContent = CDD_CSS;
  document.head.appendChild(style);
}

export function closeAllDropdowns(except = null) {
  for (const dd of Array.from(openDropdowns)) {
    if (dd !== except) dd.close();
  }
}

if (typeof document !== "undefined") {
  document.addEventListener("pointerdown", (ev) => {
    for (const dd of Array.from(openDropdowns)) {
      const target = ev.target;
      const inTrigger = dd.el.contains(target);
      const inMenu = dd.menu ? dd.menu.contains(target) : false;
      if (!inTrigger && !inMenu) dd.close();
    }
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && openDropdowns.size > 0) {
      let focusTrigger = null;
      const active = document.activeElement;
      for (const dd of Array.from(openDropdowns)) {
        if (active && (dd.el.contains(active) || dd.menu?.contains(active))) {
          focusTrigger = dd.trigger || null;
        }
        dd.close();
      }
      if (focusTrigger && focusTrigger.isConnected) {
        focusTrigger.focus();
      }
    }
  });
}

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function buildPresetIcon(name) {
  if (typeof Node !== "undefined" && name instanceof Node) return name;
  if (name === "share") {
    const svg = svgEl("svg", {
      viewBox: "0 0 16 16",
      width: 13,
      height: 13,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": 1.5,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });
    svg.append(
      svgEl("path", { d: "M8 2.25v7.5" }),
      svgEl("path", { d: "M5.25 5L8 2.25 10.75 5" }),
      svgEl("path", { d: "M3.25 8.75v3.5a1.5 1.5 0 0 0 1.5 1.5h6.5a1.5 1.5 0 0 0 1.5-1.5v-3.5" })
    );
    return svg;
  }
  if (name === "reasoning") {
    const svg = svgEl("svg", {
      viewBox: "0 0 16 16",
      width: 12,
      height: 12,
      fill: "none",
      stroke: "currentColor",
      "stroke-width": 1.5,
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
      "aria-hidden": "true",
    });
    svg.append(
      svgEl("path", {
        d: "M8 2.25a4.25 4.25 0 0 0-2.5 7.68c.45.34.75.86.75 1.44v.38h3.5v-.38c0-.58.3-1.1.75-1.44A4.25 4.25 0 0 0 8 2.25Z",
      }),
      svgEl("path", { d: "M6.5 13.75h3" })
    );
    return svg;
  }
  return null;
}

function buildCaretIcon() {
  const svg = svgEl("svg", {
    class: "cdd-caret",
    viewBox: "0 0 16 16",
    width: 11,
    height: 11,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": 1.65,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  svg.append(svgEl("path", { d: "M4.5 6.25L8 9.75l3.5-3.5" }));
  return svg;
}

export function createDropdown(
  container,
  {
    options = [],
    value = "",
    placeholder = "Select...",
    staticLabel = "",
    actionMenu = false,
    variant = "",
    align = "left",
    direction = "down", // "down" | "up"
    allowCustom = false,
    customPlaceholder = "Custom value...",
    prefixIcon = null,
    onOpen = null,
    onChange = () => {},
  } = {}
) {
  ensureDropdownStyles();

  container.classList.add("cdd");
  if (align === "right") container.classList.add("cdd-right");
  if (direction === "up") container.classList.add("cdd-up");
  if (variant) container.classList.add(`cdd-${variant}`);

  let currentValue = value;
  let currentOptions = options.slice();
  let isOpen = false;

  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "cdd-trigger";
  trigger.setAttribute("aria-haspopup", "menu");
  trigger.setAttribute("aria-expanded", "false");

  const iconNode = buildPresetIcon(prefixIcon);
  if (iconNode) {
    const iconWrap = document.createElement("span");
    iconWrap.className = "cdd-icon";
    iconWrap.appendChild(iconNode);
    trigger.appendChild(iconWrap);
  }

  const labelEl = document.createElement("span");
  labelEl.className = "cdd-label";
  trigger.appendChild(labelEl);
  trigger.appendChild(buildCaretIcon());

  const menu = document.createElement("div");
  menu.className = "cdd-menu hidden";
  menu.setAttribute("role", "menu");

  container.replaceChildren(trigger, menu);

  function renderLabel() {
    if (staticLabel) {
      labelEl.textContent = staticLabel;
      return;
    }
    const match = currentOptions.find((o) => !o.divider && o.value === currentValue);
    labelEl.textContent = match ? (match.shortLabel || match.label) : (currentValue || placeholder);
  }

  function renderMenu() {
    const frag = document.createDocumentFragment();
    for (const opt of currentOptions) {
      if (opt.divider) {
        const div = document.createElement("div");
        div.className = "cdd-divider";
        div.setAttribute("role", "separator");
        frag.appendChild(div);
        continue;
      }

      const isSelected = !actionMenu && opt.value === currentValue;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.setAttribute("role", "menuitem");
      btn.className = `cdd-item${isSelected ? " selected" : ""}`;

      const main = document.createElement("span");
      main.className = "cdd-item-main";

      const title = document.createElement("span");
      title.className = "cdd-item-title";
      title.textContent = opt.label;
      main.appendChild(title);

      if (opt.sub) {
        const sub = document.createElement("span");
        sub.className = "cdd-item-sub";
        sub.textContent = opt.sub;
        main.appendChild(sub);
      }

      btn.appendChild(main);

      if (!actionMenu) {
        const check = document.createElement("span");
        check.className = "cdd-check";
        check.textContent = isSelected ? "✓" : "";
        btn.appendChild(check);
      }

      btn.addEventListener("click", () => {
        if (actionMenu) {
          close();
          onChange(opt.value, opt);
          return;
        }
        const changed = currentValue !== opt.value;
        currentValue = opt.value;
        renderLabel();
        close();
        if (changed) onChange(currentValue, opt);
      });

      frag.appendChild(btn);
    }

    if (allowCustom) {
      const divider = document.createElement("div");
      divider.className = "cdd-divider";
      frag.appendChild(divider);

      const customRow = document.createElement("div");
      customRow.className = "cdd-custom-row";

      const inp = document.createElement("input");
      inp.type = "text";
      inp.className = "cdd-custom-input";
      inp.placeholder = customPlaceholder;
      inp.value = currentOptions.some((o) => !o.divider && o.value === currentValue) ? "" : currentValue;

      const applyBtn = document.createElement("button");
      applyBtn.type = "button";
      applyBtn.className = "cdd-custom-btn";
      applyBtn.textContent = "Use";

      const commitCustom = () => {
        const v = inp.value.trim();
        if (!v) return;
        const changed = currentValue !== v;
        currentValue = v;
        renderLabel();
        close();
        if (changed) onChange(currentValue, { value: v, label: v, custom: true });
      };

      applyBtn.addEventListener("click", commitCustom);
      inp.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter") {
          ev.preventDefault();
          commitCustom();
        }
      });

      customRow.append(inp, applyBtn);
      frag.appendChild(customRow);
    }

    menu.replaceChildren(frag);
  }

  function positionMenu() {
    if (!isOpen) return;
    if (!container.isConnected || !trigger.isConnected) {
      close();
      return;
    }

    const vw = window.innerWidth || document.documentElement?.clientWidth || 1024;
    const vh = window.innerHeight || document.documentElement?.clientHeight || 768;
    const trigRect = trigger.getBoundingClientRect();

    if (
      (trigRect.width <= 0 && trigRect.height <= 0) ||
      trigRect.bottom < 0 ||
      trigRect.top > vh ||
      trigRect.right < 0 ||
      trigRect.left > vw
    ) {
      close();
      return;
    }

    const maxAllowedW = Math.max(120, vw - VIEWPORT_MARGIN * 2);
    const maxAllowedH = Math.max(80, vh - VIEWPORT_MARGIN * 2);
    const minW = Math.min(Math.max(232, Math.ceil(trigRect.width)), maxAllowedW);

    menu.style.position = "fixed";
    menu.style.zIndex = PORTAL_Z_INDEX;
    menu.style.minWidth = `${minW}px`;
    menu.style.maxWidth = `${maxAllowedW}px`;
    menu.style.maxHeight = `${maxAllowedH}px`;

    const measuredRect = menu.getBoundingClientRect();
    const menuW = Math.min(Math.max(measuredRect.width || minW, minW), maxAllowedW);
    const naturalH = Math.max(menu.scrollHeight || 0, measuredRect.height || 0);

    const spaceBelow = Math.max(0, vh - trigRect.bottom - MENU_GAP - VIEWPORT_MARGIN);
    const spaceAbove = Math.max(0, trigRect.top - MENU_GAP - VIEWPORT_MARGIN);

    const preferUp = direction === "up";
    const openUp = preferUp
      ? spaceAbove >= naturalH || spaceAbove >= spaceBelow
      : spaceBelow < naturalH && spaceAbove > spaceBelow;

    const availH = Math.min(maxAllowedH, Math.max(80, openUp ? spaceAbove : spaceBelow));
    menu.style.maxHeight = `${Math.floor(availH)}px`;

    const clampedRect = menu.getBoundingClientRect();
    const finalH = Math.min(
      availH,
      clampedRect.height > 0 ? clampedRect.height : naturalH
    );

    let top = openUp
      ? trigRect.top - MENU_GAP - finalH
      : trigRect.bottom + MENU_GAP;
    top = Math.max(VIEWPORT_MARGIN, Math.min(top, vh - VIEWPORT_MARGIN - finalH));

    let left = align === "right" ? trigRect.right - menuW : trigRect.left;
    left = Math.max(VIEWPORT_MARGIN, Math.min(left, vw - VIEWPORT_MARGIN - menuW));

    menu.style.left = `${Math.round(left)}px`;
    menu.style.top = `${Math.round(top)}px`;
    menu.dataset.placement = openUp ? "up" : "down";
  }

  function handleWindowResize() {
    positionMenu();
  }

  function handleAncestorScroll(ev) {
    if (!isOpen) return;
    const t = ev.target;
    if (t === menu || (typeof Node !== "undefined" && t instanceof Node && menu.contains(t))) {
      return;
    }
    if (
      t === document ||
      t === window ||
      (typeof Node !== "undefined" && t instanceof Node && t.contains(container))
    ) {
      positionMenu();
    }
  }

  function detachViewportListeners() {
    if (typeof window === "undefined") return;
    window.removeEventListener("resize", handleWindowResize);
    window.removeEventListener("scroll", handleAncestorScroll, { capture: true });
  }

  function focusMenuItem(which = "first") {
    const items = Array.from(menu.querySelectorAll(".cdd-item"));
    if (items.length === 0) return;
    if (which === "selected") {
      const sel = items.find((el) => el.classList.contains("selected"));
      (sel || items[0]).focus();
      return;
    }
    if (which === "last") {
      items[items.length - 1].focus();
      return;
    }
    items[0].focus();
  }

  function handleMenuKeydown(ev) {
    if (!isOpen) return;
    const items = Array.from(menu.querySelectorAll(".cdd-item"));
    const customInput = menu.querySelector(".cdd-custom-input");

    if (ev.target === customInput) {
      if (ev.key === "ArrowUp" && items.length > 0) {
        ev.preventDefault();
        items[items.length - 1].focus();
      }
      return;
    }

    const idx = items.indexOf(ev.target);
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (items.length === 0) return;
      if (idx === items.length - 1 && customInput) {
        customInput.focus();
      } else {
        items[(idx + 1 + items.length) % items.length].focus();
      }
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (items.length === 0) return;
      items[(idx - 1 + items.length) % items.length].focus();
    } else if (ev.key === "Home") {
      if (items.length > 0) {
        ev.preventDefault();
        items[0].focus();
      }
    } else if (ev.key === "End") {
      if (items.length > 0) {
        ev.preventDefault();
        items[items.length - 1].focus();
      }
    }
  }

  menu.addEventListener("keydown", handleMenuKeydown);

  function open() {
    closeAllDropdowns(api);
    if (typeof onOpen === "function") onOpen();
    isOpen = true;
    renderMenu();
    if (document.body && menu.parentNode !== document.body) {
      document.body.appendChild(menu);
    }
    menu.classList.add("cdd-menu-portaled");
    menu.classList.remove("hidden");
    container.classList.add("open");
    trigger.setAttribute("aria-expanded", "true");
    openDropdowns.add(api);
    positionMenu();
    if (typeof window !== "undefined") {
      window.addEventListener("resize", handleWindowResize, { passive: true });
      window.addEventListener("scroll", handleAncestorScroll, { capture: true, passive: true });
    }
  }

  function close() {
    if (!isOpen) return;
    isOpen = false;
    detachViewportListeners();
    menu.classList.add("hidden");
    menu.classList.remove("cdd-menu-portaled");
    menu.style.position = "";
    menu.style.zIndex = "";
    menu.style.left = "";
    menu.style.top = "";
    menu.style.minWidth = "";
    menu.style.maxWidth = "";
    menu.style.maxHeight = "";
    delete menu.dataset.placement;
    if (container.isConnected) {
      if (menu.parentNode !== container) container.appendChild(menu);
    } else if (menu.parentNode) {
      menu.remove();
    }
    container.classList.remove("open");
    trigger.setAttribute("aria-expanded", "false");
    openDropdowns.delete(api);
  }

  function onTriggerClick(ev) {
    ev.stopPropagation();
    if (isOpen) close();
    else open();
  }

  function onTriggerKeydown(ev) {
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (!isOpen) open();
      focusMenuItem("first");
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (!isOpen) open();
      focusMenuItem("last");
    }
  }

  trigger.addEventListener("click", onTriggerClick);
  trigger.addEventListener("keydown", onTriggerKeydown);

  function destroy() {
    close();
    trigger.removeEventListener("click", onTriggerClick);
    trigger.removeEventListener("keydown", onTriggerKeydown);
    menu.removeEventListener("keydown", handleMenuKeydown);
    if (menu.parentNode) menu.remove();
  }

  const api = {
    el: container,
    menu,
    trigger,
    open,
    close,
    destroy,
    getValue: () => currentValue,
    setValue(v, silent = true) {
      const changed = currentValue !== v;
      currentValue = v;
      renderLabel();
      if (isOpen) {
        renderMenu();
        positionMenu();
      }
      if (!silent && changed) onChange(currentValue);
    },
    setOptions(nextOpts, nextValue) {
      currentOptions = nextOpts.slice();
      if (nextValue !== undefined) currentValue = nextValue;
      renderLabel();
      if (isOpen) {
        renderMenu();
        positionMenu();
      }
    },
  };

  renderLabel();
  return api;
}
