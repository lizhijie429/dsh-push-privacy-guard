/**
 * Worker that evaluates the regexes from user-supplied extraRules.
 *
 * A custom pattern could otherwise backtrack inside the Host's main thread and
 * freeze every DSH request. The parent waits on a SharedArrayBuffer with a
 * timeout and discards this worker when a rule runs too long.
 */

import { parentPort, workerData } from 'node:worker_threads'

const header = new Int32Array(workerData.control)
const bytes = new Uint8Array(workerData.data)
const encoder = new TextEncoder()
const MAX_RAW_MATCHES_PER_RULE = 2048

const rules = workerData.rules.map(rule => ({
  ...rule,
  precheck: typeof rule.precheck === 'string' ? rule.precheck.toLowerCase() : undefined,
  re: new RegExp(rule.pattern, rule.flags),
}))
const rulesById = new Map(rules.map(rule => [rule.id, rule]))

function publish(status, text) {
  const encoded = encoder.encode(text)
  if (encoded.length > bytes.length) {
    Atomics.store(header, 1, 0)
    Atomics.store(header, 0, 2)
    Atomics.notify(header, 0)
    return
  }
  bytes.set(encoded, 0)
  Atomics.store(header, 1, encoded.length)
  Atomics.store(header, 0, status)
  Atomics.notify(header, 0)
}

parentPort.on('message', message => {
  try {
    const line = String(message?.line ?? '')
    const lower = line.toLowerCase()
    const active = new Set(Array.isArray(message?.active) ? message.active : [])
    const out = []
    for (const rule of rules) {
      if (!active.has(rule.id)) continue
      if (rule.precheck !== undefined && !lower.includes(rule.precheck)) continue
      const re = rule.re
      re.lastIndex = 0
      let count = 0
      let match
      while ((match = re.exec(line)) !== null) {
        if (match[0].length === 0 && re.lastIndex === match.index) re.lastIndex += 1
        const value = rule.capture !== undefined ? match[rule.capture] : match[0]
        out.push({
          ruleId: rule.id,
          index: match.index,
          value: value === undefined ? '' : String(value),
          full: match[0],
        })
        count += 1
        if (count > MAX_RAW_MATCHES_PER_RULE) {
          throw new Error(`custom rule ${rule.id} produced too many matches on one line`)
        }
      }
    }
    publish(1, JSON.stringify(out))
  } catch (error) {
    publish(2, String(error?.message ?? error))
  }
})
