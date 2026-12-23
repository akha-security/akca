package crawler

import "fmt"

type SmartActionConfig struct {
	MaxActionsPerStep int  `json:"max_actions_per_step"`
	FillForms         bool `json:"fill_forms"`
	TraverseShadowDOM bool `json:"traverse_shadow_dom"`
	TriggerHover      bool `json:"trigger_hover"`
}

func DefaultSmartActionConfig() SmartActionConfig {
	return SmartActionConfig{MaxActionsPerStep: 12, TraverseShadowDOM: true}
}

// GenerateSmartActionScript returns a deterministic multi-wave browser script
// that activates safe, non-form navigation controls (tabs, menus, accordions,
// collapsed details, Radix/Bootstrap triggers, and SPA router elements) and
// records all revealed links, SPA routes, and DOM/URL state transitions.
//
// Discovery never fills or submits forms when FillForms is false.
func GenerateSmartActionScript(cfg SmartActionConfig) string {
	limit := cfg.MaxActionsPerStep
	if limit < 0 {
		limit = 0
	}
	if limit > 25 {
		limit = 25
	}
	return fmt.Sprintf(`(async function() {
 if (window.__akca_smart_action_done) return { links: [], spa_routes: [], transitions: [] };
 window.__akca_smart_action_done = true;
 function nodes(root) {
  const out = Array.from(root.querySelectorAll('*'));
  if (%t) for (const el of [...out]) if (el.shadowRoot) out.push(...nodes(el.shadowRoot));
  return out;
 }
 function collectLinks() {
  return nodes(document).filter(el => el.tagName === 'A' && el.href).map(el => el.href);
 }
 function collectRouteAttrs() {
  const routes = [];
  for (const el of nodes(document)) {
   for (const attr of ['routerlink', 'data-route', 'data-href', 'data-nav', 'ng-reflect-router-link']) {
    const val = el.getAttribute && el.getAttribute(attr);
    if (val && (val.startsWith('/') || val.startsWith('#/'))) {
     try { routes.push(new URL(val, location.href).href); } catch (_) { routes.push(val); }
    }
   }
  }
  if (Array.isArray(window.__akcaSPARoutes)) routes.push(...window.__akcaSPARoutes);
  return routes;
 }
 function labelOf(el) {
  return ((el.textContent || '') + ' ' + (el.getAttribute('aria-label') || '') + ' ' + (el.getAttribute('title') || '')).trim().replace(/\s+/g, ' ').slice(0, 80);
 }
 function selectorOf(el) {
  if (el.id) return '#' + el.id;
  const tag = (el.tagName || 'el').toLowerCase();
  const role = el.getAttribute('role');
  if (role) return tag + '[role="' + role + '"]';
  const ac = el.getAttribute('aria-controls');
  if (ac) return tag + '[aria-controls="' + ac + '"]';
  const dt = el.getAttribute('data-bs-toggle') || el.getAttribute('data-toggle') || el.getAttribute('data-state');
  if (dt) return tag + '[data-toggle="' + dt + '"]';
  return tag;
 }
 const destructiveRe = /delete|remove|logout|sign[\s.-]?out|log[\s.-]?out|purchase|pay|checkout|submit|confirm|destroy|reset|revoke|deactivate|cancel|unsubscribe|transfer|send|drop|purge/i;
 const safeNavLabelRe = /load more|show more|next|view all|expand|details|overview|settings|users|billing|profile|activity|logs|api|keys|tokens|members|roles|audit|reports/i;
 function isSafeInteractive(el) {
  if (!el || el.disabled || el.offsetParent === null || el.closest('form')) return false;
  const tag = el.tagName;
  const role = (el.getAttribute('role') || '').toLowerCase();
  const type = (el.getAttribute('type') || '').toLowerCase();
  if (type === 'submit' || type === 'reset') return false;
  const label = labelOf(el);
  if (destructiveRe.test(label)) return false;
  if (tag === 'BUTTON' && type === 'button' && el.hasAttribute('aria-controls') && (role === 'tab' || el.getAttribute('aria-expanded') === 'false')) return true;
  if (role === 'tab' || role === 'menuitem' || role === 'treeitem') return true;
  if (el.getAttribute('aria-expanded') === 'false') return true;
  if (el.getAttribute('data-state') === 'closed' && (tag === 'BUTTON' || role === 'tab' || role === 'button')) return true;
  const bsToggle = (el.getAttribute('data-bs-toggle') || el.getAttribute('data-toggle') || '').toLowerCase();
  if (bsToggle === 'tab' || bsToggle === 'pill' || bsToggle === 'collapse') return true;
  if (tag === 'SUMMARY' && el.parentElement && el.parentElement.tagName === 'DETAILS' && !el.parentElement.hasAttribute('open')) return true;
  if (el.hasAttribute('routerlink') || el.hasAttribute('data-route') || el.hasAttribute('data-nav')) return true;
  if (tag === 'BUTTON' && (type === 'button' || type === '') && el.closest('nav, [role="navigation"], [role="tablist"]')) return true;
  if (tag === 'BUTTON' && (type === 'button' || type === '') && safeNavLabelRe.test(label)) return true;
  return false;
 }
 const limit = %d;
 const clicked = new WeakSet();
 const allLinks = new Set(collectLinks());
 const allRoutes = new Set(collectRouteAttrs());
 const transitions = [];
 let count = 0;
 for (let wave = 0; wave < 2 && count < limit; wave++) {
  let waveClicks = 0;
  for (const el of nodes(document)) {
   if (count >= limit) break;
   if (clicked.has(el) || !isSafeInteractive(el)) continue;
   clicked.add(el);
   const beforeURL = location.href;
   const beforeLinks = new Set(collectLinks());
   const beforeLen = document.documentElement ? document.documentElement.innerHTML.length : 0;
   const actionLabel = labelOf(el) || selectorOf(el);
   const sel = selectorOf(el);
   try { el.click(); } catch (_) { continue; }
   count++; waveClicks++;
   await new Promise(resolve => setTimeout(resolve, 120));
   const afterURL = location.href;
   const afterLen = document.documentElement ? document.documentElement.innerHTML.length : 0;
   const afterLinks = collectLinks();
   const newLinks = [];
   for (const href of afterLinks) {
    allLinks.add(href);
    if (!beforeLinks.has(href)) newLinks.push(href);
   }
   for (const r of collectRouteAttrs()) allRoutes.add(r);
   if (afterURL !== beforeURL) allRoutes.add(afterURL);
   const domChanged = afterLen !== beforeLen || newLinks.length > 0;
   if (transitions.length < 25) {
    transitions.push({ action: actionLabel, selector: sel, from_url: beforeURL, to_url: afterURL, dom_changed: domChanged, new_links: newLinks.slice(0, 20) });
   }
  }
  if (waveClicks === 0) break;
 }
 return { links: Array.from(allLinks), spa_routes: Array.from(allRoutes), transitions };
})();`, cfg.TraverseShadowDOM, limit)
}

// GenerateSafeFilterProbeScript returns an opt-in script that enters a benign
// query string into read-only search/filter controls outside mutating forms to
// trigger live-search XHR/fetch endpoints without submitting forms.
func GenerateSafeFilterProbeScript(maxInputs int) string {
	if maxInputs <= 0 {
		maxInputs = 4
	}
	if maxInputs > 10 {
		maxInputs = 10
	}
	return fmt.Sprintf(`(async function() {
 if (window.__akca_filter_probe_done) return 0;
 window.__akca_filter_probe_done = true;
 const protoSetter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
 if (!protoSetter || !protoSetter.set) return 0;
 const denyNameRe = /pass|pwd|secret|token|csrf|card|cvv|iban|ssn|email|user|login|auth|otp|pin|phone/i;
 const allowHintRe = /search|filter|query|find|lookup|keyword/i;
 let probed = 0;
 const inputs = Array.from(document.querySelectorAll('input[type="search"], [role="searchbox"], input'));
 for (const el of inputs) {
  if (probed >= %d) break;
  if (!el || el.disabled || el.readOnly || el.offsetParent === null) continue;
  const tag = (el.tagName || '').toUpperCase();
  if (tag !== 'INPUT') continue;
  const t = (el.getAttribute('type') || 'text').toLowerCase();
  if (t !== 'search' && t !== 'text' && t !== '') continue;
  const form = el.closest('form');
  if (form) {
   const m = (form.getAttribute('method') || 'get').toLowerCase();
   if (m === 'post' || m === 'put' || m === 'delete' || m === 'patch') continue;
  }
  const meta = ((el.getAttribute('name') || '') + ' ' + (el.getAttribute('id') || '') + ' ' + (el.getAttribute('placeholder') || '') + ' ' + (el.getAttribute('aria-label') || '')).trim();
  if (denyNameRe.test(meta)) continue;
  const isSearchRole = (el.getAttribute('role') || '').toLowerCase() === 'searchbox' || t === 'search';
  if (!isSearchRole && !allowHintRe.test(meta)) continue;
  try {
   protoSetter.set.call(el, 'test');
   el.dispatchEvent(new Event('input', { bubbles: true }));
   el.dispatchEvent(new Event('change', { bubbles: true }));
   probed++;
   await new Promise(resolve => setTimeout(resolve, 150));
  } catch (_) {}
 }
 return probed;
})();`, maxInputs)
}
