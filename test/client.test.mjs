import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { DEFAULTS } from '../lib/config.mjs'

const SOURCE = readFileSync(new URL('../client.js', import.meta.url), 'utf8')

/** Minimal React stand-in: enough to execute the page module without a DOM. */
function makeReact() {
  return {
    createElement(type, props, ...children) {
      return { type, props: props ?? {}, children }
    },
    useState(initial) {
      return [typeof initial === 'function' ? initial() : initial, () => {}]
    },
    useEffect() {},
  }
}

function loadClientModule(reactOverride) {
  let registration
  const window = {
    __ModuleLoader__: {
      load(entry) {
        registration = entry
      },
    },
  }
  new Function('window', SOURCE)(window)
  assert.ok(registration, 'client bundle must register a module')
  assert.equal(registration.id, 'dsh-push-privacy-guard')
  const primitives = {
    Menu: function DshMenu() { return null },
    IconChevronDownOutlineRegular: function DshChevronDown() { return null },
  }
  const exports = registration.factory(specifier => {
    if (specifier === 'react') return reactOverride ?? makeReact()
    if (specifier === '@deepseek-ai/dsh-client-ui-primitives/client') return primitives
    throw new Error(`unexpected require: ${specifier}`)
  })
  return exports
}

function mount({ showInSettings = true, publish = true } = {}) {
  const exports = loadClientModule()
  const registered = []
  const dictionaries = []
  const ctx = {
    locale: {
      bind: () => key => key,
      register: (ns, dict) => {
        dictionaries.push({ ns, dict })
        return () => {}
      },
    },
    slots: {
      inject(name, callback) {
        const allowed = new Set(['settings.section', 'settings.section.icon', 'plugins.bundle.config'])
        assert.ok(
          allowed.has(name),
          `unexpected slot inject: ${name}`,
        )
        return callback()
      },
      register(options, component) {
        const entry = { options, component }
        registered.push(entry)
        return () => {
          const index = registered.indexOf(entry)
          if (index !== -1) registered.splice(index, 1)
        }
      },
    },
    effect(effect) {
      effect()
    },
  }
  exports.apply(ctx)
  if (publish) {
    exports.__settings.publishSettingsEntryVisibility({
      fields: [{ key: 'showInSettings', value: showInSettings }],
    })
  }
  return { exports, registered, dictionaries }
}

test('the client registers the package settings tab plus the opted-in settings section and icon', () => {
  const { exports, registered, dictionaries } = mount()
  assert.deepEqual(exports.inject, ['slots', 'locale'])
  assert.equal(registered.length, 3)
  const entry = registered.find(item => item.options.name === 'settings.section')
  const icon = registered.find(item => item.options.name === 'settings.section.icon')
  const bundle = registered.find(item => item.options.name === 'plugins.bundle.config')
  assert.ok(entry, 'settings.section contribution')
  assert.ok(icon, 'settings.section.icon contribution')
  assert.ok(bundle, 'plugins.bundle.config keeps the page reachable without the Settings entry')
  assert.equal(bundle.options.key, 'dsh-push-privacy-guard')
  assert.equal(bundle.options.locale, 'settings.push-privacy-guard')
  assert.equal(registered.some(item => item.options.name === 'plugins.row.config'), false)
  assert.equal(registered.some(item => item.options.name === 'plugins.bundle.settings'), false)
  assert.equal(registered.some(item => item.options.name === 'plugins.item'), false)
  assert.doesNotMatch(SOURCE, /plugins\.row\.config/)
  assert.doesNotMatch(SOURCE, /plugins\.bundle\.settings/)
  assert.doesNotMatch(SOURCE, /plugins\.item/)
  assert.doesNotMatch(SOURCE, /RowConfigPage/)
  assert.equal(entry.options.name, 'settings.section')
  assert.equal(entry.options.id, 'push-privacy-guard')
  assert.equal(entry.options.order, 80)
  assert.equal(entry.options.label(), 'label')
  assert.equal(icon.options.id, 'push-privacy-guard', 'the icon id must match the section id')
  const rendered = icon.component({ size: 22, active: true })
  assert.equal(rendered.type, 'span')
  assert.equal(rendered.props.style.width, 22)
  assert.equal(rendered.props.style.opacity, undefined, 'the shell owns active/inactive icon colour')
  const iconHtml = rendered.props.dangerouslySetInnerHTML.__html
  assert.match(iconHtml, /<svg/)
  assert.match(iconHtml, /viewBox="0 0 16 16"/)
  assert.match(iconHtml, /stroke="currentColor"/)
  assert.doesNotMatch(iconHtml, /linearGradient|fill="url\(/)
  // Inserting a host-served page would land here again; the UI guidelines
  // require a React slot component instead.
  assert.doesNotMatch(SOURCE, /<iframe/)
  assert.doesNotMatch(SOURCE, /'iframe'/)
  assert.equal(dictionaries.length, 1)
  assert.equal(dictionaries[0].ns, 'settings.push-privacy-guard')
})

test('both settings positions use the same plugin title as the Plugins page', () => {
  const { exports } = mount()
  assert.equal(exports.__settings.zh.label, '推送隐私检查')
  assert.equal(exports.__settings.zh.title, '推送隐私检查')
  assert.equal(exports.__settings.en.label, 'Push Privacy Guard')
  assert.equal(exports.__settings.en.title, 'Push Privacy Guard')
  assert.equal(typeof exports.__settings.zh.field_showInSettings, 'string')
  assert.equal(typeof exports.__settings.zh.field_showInSettings_hint, 'string')
  assert.equal(typeof exports.__settings.en.field_showInSettings_hint, 'string')
  assert.equal(typeof exports.__settings.zh.fieldHelp, 'string')
  assert.equal(typeof exports.__settings.en.fieldHelp, 'string')
})

test('the DSH Settings entry is hidden by default and follows showInSettings live', () => {
  const hidden = mount({ publish: false })
  assert.equal(hidden.registered.length, 1)
  assert.equal(hidden.registered[0].options.name, 'plugins.bundle.config')
  assert.equal(hidden.registered.some(entry => entry.options.name === 'settings.section'), false)
  assert.equal(hidden.registered.some(entry => entry.options.name === 'settings.section.icon'), false)

  hidden.exports.__settings.publishSettingsEntryVisibility({
    fields: [{ key: 'showInSettings', value: true }],
  })
  assert.ok(hidden.registered.some(entry => entry.options.name === 'settings.section'))
  assert.ok(hidden.registered.some(entry => entry.options.name === 'settings.section.icon'))

  hidden.exports.__settings.publishSettingsEntryVisibility({
    fields: [{ key: 'showInSettings', value: false }],
  })
  assert.equal(hidden.registered.some(entry => entry.options.name === 'settings.section'), false)
  assert.equal(hidden.registered.length, 1)
  assert.ok(hidden.registered.some(entry => entry.options.name === 'plugins.bundle.config'))

  const off = mount({ showInSettings: false })
  assert.equal(off.registered.length, 1)
  assert.equal(off.registered[0].options.name, 'plugins.bundle.config')
})

test('the settings section renders its hero and loading state without a DOM', () => {
  const { registered } = mount()
  const component = registered.find(item => item.options.name === 'settings.section').component
  const element = component({ close() {} })
  // The registered outlet is a thin wrapper that binds the localized `t`;
  // render the page it returns, the way the slot owner would.
  const tree = element.type(element.props)
  assert.equal(tree.type, 'section')
  const rendered = JSON.stringify(tree)
  assert.match(rendered, /pg-page/)
  assert.match(rendered, /pg-title/)
  assert.equal((rendered.match(/"className":"pg-hero"/g) || []).length, 1)
  assert.equal((rendered.match(/"className":"pg-title"/g) || []).length, 1)
  assert.match(rendered, /loading/)
  // The stylesheet travels with the page and uses only published theme tokens.
  assert.match(rendered, /--dsw-alias-border-l1/)
  assert.doesNotMatch(rendered, /--dsw-color-/)
})

test('the package settings tab directly renders SettingsPage without a duplicate hero', () => {
  const { registered } = mount()
  const element = registered.find(item => item.options.name === 'plugins.bundle.config').component({
    close() {},
    showHeader: true,
  })
  let tree = element
  while (tree !== null && typeof tree === 'object' && typeof tree.type === 'function') {
    tree = tree.type(tree.props)
  }
  assert.equal(tree.type, 'section')
  const rendered = JSON.stringify(tree)
  assert.equal((rendered.match(/"className":"pg-page"/g) || []).length, 1)
  assert.match(rendered, /loading/)
  assert.equal((rendered.match(/"className":"pg-hero"/g) || []).length, 0)
  assert.equal((rendered.match(/"className":"pg-title"/g) || []).length, 0)
  assert.equal((rendered.match(/"className":"pg-subtitle"/g) || []).length, 0)
})

test('the page renders its ready state with config, pending and allowlist data', () => {
  const fields = [
    { key: 'enabled', type: 'boolean', group: 'basic', value: true },
    { key: 'showInSettings', type: 'boolean', group: 'basic', hint: 'settingsEntry', value: true },
    { key: 'approvalScope', type: 'enum', group: 'policy', value: 'global', options: ['global', 'project', 'session'] },
    { key: 'maxApprovalItems', type: 'number', group: 'limits', value: 25, min: 1, max: 100 },
    { key: 'projectWhitelistFile', type: 'string', group: 'project', value: '.dsh/whitelist.json' },
    { key: 'ignorePaths', type: 'list', group: 'rules', value: ['**/dist/**'] },
    { key: 'extraRules', type: 'json', group: 'rules', value: [] },
  ]
  const data = {
    ok: true,
    version: '0.5.0',
    fields,
    config: { enabled: true, approvalScope: 'global' },
    global: {
      file: 'C:/state/whitelist.json',
      entries: [{ id: 'abcdabcdabcdabcd', rule: 'email', masked: 'a***@b.c', firstFile: 'src/a.ts', allowed: true }],
    },
    project: { file: '.dsh/whitelist.json', entries: [] },
    pending: [{ identity: '0123456789abcdef', ruleId: 'openai-key', masked: 'sk-a****', file: 'src/config.ts' }],
    paths: { whitelistFile: 'C:/state/whitelist.json' },
  }
  const draft = {}
  for (const field of fields) {
    if (field.type === 'boolean') draft[field.key] = field.value
    else if (field.type === 'number') draft[field.key] = String(field.value)
    else draft[field.key] = String(field.value)
  }
  // Queue the hook states the ready render needs: data, status, error, draft,
  // field errors, cwd, cwd input, busy and toast.
  const t = (key) => {
    if (key === 'field_showInSettings_hint') return 'DSH Settings entry hint.'
    if (key === 'fieldHelp') return '字段说明'
    if (key.startsWith('field_')) return `label:${key}`
    return key
  }
  function renderEntry(name, extraProps = {}) {
    const queued = [data, 'ready', '', draft, {}, '', '', false, null]
    let index = 0
    const react = {
      createElement: (type, props, ...children) => ({ type, props: props ?? {}, children }),
      useState: () => [queued[index++], () => {}],
      useEffect: () => {},
    }
    const exports = loadClientModule(react)
    const registered = []
    exports.apply({
      locale: { bind: () => t, register: () => () => {} },
      slots: {
        inject: (_name, callback) => callback(),
        register: (options, component) => {
          registered.push({ options, component })
          return () => {}
        },
      },
      effect: effect => effect(),
    })
    exports.__settings.publishSettingsEntryVisibility({ fields: [{ key: 'showInSettings', value: true }] })
    let element = registered.find(item => item.options.name === name).component({ close() {}, ...extraProps })
    while (element !== null && typeof element === 'object' && typeof element.type === 'function') {
      element = element.type(element.props)
    }
    return JSON.stringify(element)
  }

  const rendered = renderEntry('plugins.bundle.config', { showHeader: true })
  for (const marker of ['pg-grid', 'statusTitle', 'configTitle', 'saveConfig', 'resetConfig', 'pendingTitle', 'globalTitle', 'projectTitle', 'pg-card', 'pg-table', '0123456789abcdef', 'abcdabcdabcdabcd', 'field_enabled', 'field_showInSettings', 'field_approvalScope', 'field_maxApprovalItems', 'field_projectWhitelistFile', 'field_ignorePaths', 'field_extraRules']) {
    assert.match(rendered, new RegExp(marker.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')))
  }
  assert.equal((rendered.match(/"className":"pg-page"/g) || []).length, 1)
  assert.equal((rendered.match(/"className":"pg-hero"/g) || []).length, 0)
  assert.equal((rendered.match(/"className":"pg-title"/g) || []).length, 0)
  // The number control renders the saved value and its bounds.
  assert.match(rendered, /"value":"25"/)
  assert.match(rendered, /"min":1/)
  assert.match(rendered, /"type":"textarea"/)
  assert.match(rendered, /group_rules/)
  // The list and JSON fields use the same stacked full-width row layout as the
  // Task Notifier and Root Temp Guard settings pages; the other five do not.
  assert.equal((rendered.match(/"className":"pg-row pg-row--wide"/g) || []).length, 2)
  assert.equal((rendered.match(/"className":"pg-row"/g) || []).length, 5)
  // The showInSettings explanation is a label info button + tooltip, not a
  // persistent hint line under the checkbox.
  assert.match(rendered, /"type":"button","className":"pg-info"/)
  assert.match(rendered, /"aria-label":"字段说明"/)
  assert.match(rendered, /"aria-describedby":"privacy-guard-showInSettings-hint"/)
  assert.match(rendered, /"className":"pg-tip","id":"privacy-guard-showInSettings-hint","role":"tooltip"/)
  assert.match(rendered, /DSH Settings entry hint\./)
  assert.equal(rendered.includes('"className":"pg-hint"'), false)

  // The opt-in DSH Settings dialog section still renders the same full form,
  // with its own hero because the Settings dialog has no package hero above it.
  const sectionRendered = renderEntry('settings.section')
  assert.equal((sectionRendered.match(/"className":"pg-page"/g) || []).length, 1)
  assert.equal((sectionRendered.match(/"className":"pg-hero"/g) || []).length, 1)
  assert.equal((sectionRendered.match(/"className":"pg-title"/g) || []).length, 1)
  for (const marker of ['pg-grid', 'configTitle', 'saveConfig', 'field_extraRules', 'v0.5.0']) {
    assert.match(sectionRendered, new RegExp(marker))
  }
})

test('hint bubble placement is clamped to the viewport and flips below its button', () => {
  const { exports } = mount()
  const { tipPlacement } = exports.__settings
  const viewport = { width: 800, height: 600 }
  assert.deepEqual(tipPlacement({ top: 240, bottom: 258, left: 40, width: 18 }, { width: 280, height: 54 }, viewport), {
    left: 8,
    top: 176,
    placement: 'above',
    arrow: 41,
  })
  assert.equal(
    tipPlacement({ top: 240, bottom: 258, left: 760, width: 18 }, { width: 280, height: 54 }, viewport).left,
    viewport.width - 280 - 8,
  )
  const flipped = tipPlacement({ top: 10, bottom: 28, left: 300, width: 18 }, { width: 280, height: 54 }, viewport)
  assert.equal(flipped.placement, 'below')
  assert.equal(flipped.top, 38)
  const narrow = tipPlacement({ top: 240, bottom: 258, left: 100, width: 18 }, { width: 280, height: 54 }, {
    width: 200,
    height: 600,
  })
  assert.equal(narrow.left, 8)
  assert.ok(narrow.arrow >= 14 && narrow.arrow <= 200 - 8 - 14)
  assert.match(SOURCE, /\.pg-tip \{ position: fixed/)
  assert.match(SOURCE, /\.pg-tip\[data-open\]/)
  assert.doesNotMatch(SOURCE, /\.pg-info:hover \.pg-tip/)
})

test('Chinese and English dictionaries expose the same keys', () => {
  const { dictionaries } = mount()
  const { zh, en } = dictionaries[0].dict
  assert.deepEqual(Object.keys(en).sort(), Object.keys(zh).sort())
  for (const key of ['title', 'subtitle', 'saveConfig', 'pendingTitle', 'field_enabled', 'notice1']) {
    assert.equal(typeof zh[key], 'string', `zh ${key}`)
    assert.equal(typeof en[key], 'string', `en ${key}`)
  }
})

test('every runtime config field has a localized settings label', () => {
  const { dictionaries } = mount()
  const { zh, en } = dictionaries[0].dict
  for (const key of Object.keys(DEFAULTS)) {
    assert.equal(typeof zh[`field_${key}`], 'string', `zh field_${key}`)
    assert.equal(typeof en[`field_${key}`], 'string', `en field_${key}`)
  }
})
test('every literal translation key used by the page exists in both dictionaries', () => {
  const { dictionaries } = mount()
  const { zh, en } = dictionaries[0].dict
  const keys = new Set([...SOURCE.matchAll(/\bt\('([A-Za-z0-9_]+)'\)/g)].map(match => match[1]))
  assert.equal(keys.size > 30, true)
  for (const key of keys) {
    assert.equal(typeof zh[key], 'string', `zh is missing ${key}`)
    assert.equal(typeof en[key], 'string', `en is missing ${key}`)
  }
})

test('the stylesheet only references published DSH theme tokens', () => {
  const match = SOURCE.match(/const CSS = `([\s\S]*?)`/)
  assert.ok(match, 'the page must ship its stylesheet')
  const tokens = [...match[1].matchAll(/var\((--[a-z0-9-]+)/gi)].map(entry => entry[1])
  // `--pg-tip-arrow` is the page-local arrow offset, not a theme value.
  const themeTokens = tokens.filter(entry => !entry.startsWith('--pg-'))
  assert.equal(themeTokens.length > 0, true)
  for (const token of themeTokens) {
    assert.match(token, /^--dsw-(?:alias|specific|radius)-/, `${token} is not a published DSH theme token`)
  }
  assert.equal(match[1].includes('--dsw-color-'), false)
})

test('settings cards follow the DSH General Settings surface and spacing', () => {
  const match = SOURCE.match(/const CSS = `([\s\S]*?)`/)
  assert.ok(match, 'the page must ship its stylesheet')
  const css = match[1]
  const card = css.match(/\.pg-card \{[^}]*\}/)
  assert.ok(card, 'the page must style its section cards')
  assert.match(card[0], /border: 0\.5px solid var\(--dsw-alias-settings-card-stroke/)
  assert.match(card[0], /border-radius: var\(--dsw-radius-xl/)
  assert.match(card[0], /background: var\(--dsw-alias-settings-card-fill/)
  assert.match(card[0], /padding: 16px/)
  assert.equal(card[0].includes('border-radius: 14px'), false)
  const row = css.match(/\.pg-row \{[^}]*\}/)
  assert.ok(row, 'the page must style its card rows')
  assert.match(row[0], /border-bottom: 0\.5px solid var\(--dsw-alias-border-l2/)
})

test('textarea fields stack full-width beneath their labels', () => {
  const match = SOURCE.match(/const CSS = `([\s\S]*?)`/)
  assert.ok(match, 'the page must ship its stylesheet')
  const css = match[1]
  const wideRow = css.match(/\.pg-row--wide \{[^}]*\}/)
  assert.ok(wideRow, 'textarea rows must opt into the stacked layout')
  assert.match(wideRow[0], /grid-template-columns: minmax\(0, 1fr\)/)
  const wideLabel = css.match(/\.pg-row--wide \.pg-row-label \{[^}]*\}/)
  assert.ok(wideLabel, 'the wide-row label must sit above the textarea')
  assert.match(wideLabel[0], /padding-top: 0/)
  const wideControl = css.match(/\.pg-row--wide \.pg-row-control \{[^}]*\}/)
  assert.ok(wideControl, 'the wide-row control must span the row')
  assert.match(wideControl[0], /grid-column: 1/)
  assert.match(wideControl[0], /justify-content: flex-start/)
  const wideMessage = css.match(/\.pg-row--wide \.pg-row-message \{[^}]*\}/)
  assert.ok(wideMessage, 'wide-row errors must stay full width')
  assert.match(wideMessage[0], /width: auto/)
  const textarea = css.match(/\.pg-textarea \{[^}]*\}/)
  assert.ok(textarea, 'the page must style its textareas')
  assert.match(textarea[0], /min-height: 72px/)
  assert.match(textarea[0], /resize: vertical/)
  assert.match(textarea[0], /font-family: ui-monospace/)
  const wideTextarea = css.match(/\.pg-row--wide \.pg-textarea \{[^}]*\}/)
  assert.ok(wideTextarea, 'the textarea must fill its wide row at every viewport size')
  assert.match(wideTextarea[0], /width: 100%/)
  assert.match(wideTextarea[0], /max-width: 100%/)
})

test('inputs and selects follow the DSH settings control styling', () => {
  const match = SOURCE.match(/const CSS = `([\s\S]*?)`/)
  assert.ok(match, 'the page must ship its stylesheet')
  const css = match[1]
  const input = css.match(/\.pg-input \{[^}]*\}/)
  assert.ok(input, 'the page must style text inputs')
  assert.match(input[0], /border: 0\.5px solid var\(--dsw-alias-border-l4/)
  const select = css.match(/\.pg-select \{[^}]*\}/)
  assert.ok(select, 'the page must style the select trigger')
  assert.match(select[0], /--dsw-alias-bg-module-platform/)
  assert.match(select[0], /border-radius: var\(--dsw-radius-md/)
  const control = css.match(/\.pg-row-control \{[^}]*\}/)
  assert.ok(control, 'the page must lay out its field controls')
  assert.match(control[0], /justify-content: flex-end/)
})

test('select popups use the shared DSH Menu primitive, not a native select', () => {
  assert.match(SOURCE, /require\('@deepseek-ai\/dsh-client-ui-primitives\/client'\)/)
  assert.match(SOURCE, /h\(\s*Menu,/)
  assert.match(SOURCE, /selectedId: value/)
  assert.match(SOURCE, /'aria-haspopup': 'menu'/)
  assert.doesNotMatch(SOURCE, /select\.pg-input/)
  const match = SOURCE.match(/const CSS = `([\s\S]*?)`/)
  assert.ok(match, 'the page must ship its stylesheet')
  const hover = match[1].match(/\.pg-select:hover:not\(:disabled\) \{[^}]*\}/)
  assert.ok(hover, 'the page must style the select hover state')
  assert.match(hover[0], /--dsw-alias-interactive-bg-hover/)
})

test('the settings cards and field groups stack one block per row', () => {
  const match = SOURCE.match(/const CSS = `([\s\S]*?)`/)
  assert.ok(match, 'the page must ship its stylesheet')
  const css = match[1]
  // The DSH settings panel gives the page roughly 580px while the viewport stays
  // wide, so a width media query never fires and two columns left each label
  // column too narrow to render a label.
  for (const selector of ['.pg-grid', '.pg-group-fields']) {
    const rule = css.match(new RegExp(`${selector.replace('.', '\\.')} \\{[^}]*\\}`))
    assert.ok(rule, `${selector} must ship a rule`)
    assert.match(rule[0], /grid-template-columns: minmax\(0, 1fr\)/)
    assert.equal(rule[0].includes('repeat(2'), false)
  }
})

test('draft values normalize API fields by type', () => {
  const { exports } = mount()
  const { readDraft, GROUPS } = exports.__settings
  const draft = readDraft([
    { key: 'enabled', type: 'boolean', value: false },
    { key: 'gitTimeoutMs', type: 'number', value: 5000, min: 1000 },
    { key: 'approvalScope', type: 'enum', value: 'project', options: ['global', 'project'] },
    { key: 'projectWhitelistFile', type: 'string', value: '.dsh/whitelist.json' },
    { key: 'ignorePaths', type: 'list', value: ['**/dist/**', '**/tmp/**'] },
    { key: 'extraRules', type: 'json', value: [{ id: 'custom-x', pattern: 'XYZ' }] },
  ])
  assert.deepEqual(draft, {
    enabled: false,
    gitTimeoutMs: '5000',
    approvalScope: 'project',
    projectWhitelistFile: '.dsh/whitelist.json',
    ignorePaths: '**/dist/**\n**/tmp/**',
    extraRules: '[\n  {\n    "id": "custom-x",\n    "pattern": "XYZ"\n  }\n]',
  })
  assert.deepEqual(GROUPS, ['basic', 'policy', 'project', 'rules', 'limits', 'advanced'])
})
test('validation and dirty tracking cover numbers, required text, lists and JSON', () => {
  const { exports } = mount()
  const { readDraft, countDraftChanges, validateDraft } = exports.__settings
  const fields = [
    { key: 'gitTimeoutMs', type: 'number', min: 1000, max: 120000, value: 5000 },
    { key: 'projectWhitelistFile', type: 'string', value: '.dsh/whitelist.json' },
    { key: 'logFile', type: 'string', allowEmpty: true, value: '' },
    { key: 'ignorePaths', type: 'list', value: [] },
    { key: 'extraRules', type: 'json', array: true, itemType: 'rule', value: [] },
    { key: 'enabled', type: 'boolean', value: true },
  ]
  const pristine = readDraft(fields)
  assert.equal(countDraftChanges(fields, pristine, pristine), 0)
  const edited = { ...pristine, gitTimeoutMs: '10' }
  assert.equal(countDraftChanges(fields, edited, pristine), 1)
  const invalid = validateDraft(fields, { ...pristine, gitTimeoutMs: '10', projectWhitelistFile: ' ', extraRules: '{' }, key => key)
  assert.equal(invalid.ok, false)
  assert.equal(invalid.errors.gitTimeoutMs, 'range')
  assert.equal(invalid.errors.projectWhitelistFile, 'required')
  assert.equal(invalid.errors.extraRules, 'invalidJson')
  assert.equal(invalid.errors.logFile, undefined, 'empty advanced paths fall back to the state default')
  assert.equal(validateDraft(fields, pristine, key => key).ok, true)
  assert.equal(validateDraft(fields, { ...pristine, extraRules: '{}' }, key => key).errors.extraRules, 'invalidArray')
  assert.equal(
    validateDraft(fields, { ...pristine, extraRules: '[{"id":"x"}]' }, key => key).errors.extraRules,
    'invalidRule',
  )
})
test('a preserved refresh picks up fields the Host added without touching edits', () => {
  const { exports } = mount()
  const { mergeMissingFields } = exports.__settings
  const current = { enabled: false, approvalScope: 'project' }
  const merged = mergeMissingFields(current, [
    { key: 'enabled', type: 'boolean', value: true },
    { key: 'approvalScope', type: 'enum', value: 'global', options: ['global', 'project'] },
    { key: 'newField', type: 'string', value: 'fresh' },
  ])
  assert.equal(merged.enabled, false, 'the edited value wins')
  assert.equal(merged.approvalScope, 'project', 'the edited enum wins')
  assert.equal(merged.newField, 'fresh', 'a new Host field is seeded')
  // No new fields means no new object, so no redundant state update.
  assert.equal(mergeMissingFields(current, [{ key: 'enabled', type: 'boolean', value: true }]), current)
})

test('the API helper always sends the custom client header', async () => {
  const { exports } = mount()
  const { request } = exports.__settings
  const calls = []
  const original = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init })
    return { status: 200, json: async () => ({ ok: true, fields: [] }) }
  }
  try {
    const payload = await request('/privacy-guard/api')
    assert.equal(payload.ok, true)
    assert.equal(calls[0].init.headers['X-Privacy-Guard'], '1')
    assert.equal(calls[0].init.cache, 'no-store')

    globalThis.fetch = async () => ({ status: 400, json: async () => ({ ok: false, error: 'nope' }) })
    await assert.rejects(() => request('/privacy-guard/api'), /nope/)
  } finally {
    globalThis.fetch = original
  }
})

test('the save payload carries the revision the page rendered', () => {
  const { exports } = mount()
  const { baseValues, draftValues } = exports.__settings
  const fields = [
    { key: 'enabled', type: 'boolean', value: true },
    { key: 'maxApprovalItems', type: 'number', value: 25 },
    { key: 'approvalScope', type: 'enum', value: 'global' },
    { key: 'ignorePaths', type: 'list', value: [] },
    { key: 'extraRules', type: 'json', array: true, itemType: 'rule', value: [] },
  ]
  const draft = {
    enabled: false,
    maxApprovalItems: '40',
    approvalScope: 'project',
    ignorePaths: '**/dist/**',
    extraRules: '[{"id":"custom-x","pattern":"XYZ"}]',
  }
  // `base` is what the Host reported, `values` is what the user edited.
  assert.deepEqual(baseValues(fields), {
    enabled: true,
    maxApprovalItems: 25,
    approvalScope: 'global',
    ignorePaths: [],
    extraRules: [],
  })
  assert.deepEqual(draftValues(fields, draft), {
    enabled: false,
    maxApprovalItems: 40,
    approvalScope: 'project',
    ignorePaths: ['**/dist/**'],
    extraRules: [{ id: 'custom-x', pattern: 'XYZ' }],
  })
})
test('a conflict response is recognisable and keeps the draft', () => {
  const { exports } = mount()
  const { isConflictFailure } = exports.__settings
  assert.equal(isConflictFailure({ status: 409 }), true)
  assert.equal(isConflictFailure({ status: 200, payload: { ok: false, error: 'conflict' } }), true)
  assert.equal(isConflictFailure({ status: 400, message: 'nope' }), false)
  assert.equal(isConflictFailure(undefined), false)
  // The page handles the conflict by refreshing and re-reading, not by
  // overwriting the draft.
  const source = SOURCE.slice(SOURCE.indexOf('if (isConflictFailure(failure))'))
  assert.match(source.slice(0, 400), /load\(cwd, \{ reseed: false \}\)/)
  assert.match(source.slice(0, 400), /configConflict/)
})

test('a deployment without the settings routes gets its own explanation', () => {
  const { exports } = mount()
  const { isSettingsApiUnavailable } = exports.__settings
  // The routes only register on a loopback DSH web server.
  assert.equal(isSettingsApiUnavailable({ status: 404, message: 'HTTP 404' }), true)
  assert.equal(isSettingsApiUnavailable({ status: 405 }), true)
  assert.equal(isSettingsApiUnavailable({ status: 200, invalid: true }), true, 'an HTML page is not this API')
  assert.equal(isSettingsApiUnavailable({ status: 400, message: 'nope' }), false)
  assert.equal(isSettingsApiUnavailable({ status: 500 }), false)
  const { zh, en } = exports.__settings
  for (const dict of [zh, en]) {
    assert.match(dict.apiUnavailable, /设置接口|settings API/)
    assert.match(dict.apiUnavailable, /回环|loopback/i)
  }
})

test('the configuration card offers reset-to-defaults with a confirmation', () => {
  const { exports } = mount()
  const { zh, en } = exports.__settings
  assert.equal(typeof zh.resetConfig, 'string')
  assert.equal(typeof en.resetConfig, 'string')
  assert.equal(typeof zh.confirmResetConfig, 'string')
  assert.equal(typeof en.confirmResetConfig, 'string')
  assert.match(SOURCE, /action: 'reset-config'/)
  assert.match(SOURCE, /t\('confirmResetConfig'\)/)
  assert.match(SOURCE, /t\('resetConfig'\)/)
})
