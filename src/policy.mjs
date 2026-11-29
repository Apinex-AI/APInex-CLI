import { isAbsolute, resolve } from 'node:path'

const OFFICIAL_API = 'https://api.apinex.bond'
const OFFICIAL_SITE = 'https://apinex.bond'
export const DEFAULT_MODEL = 'deepseek-v4-flash'

export function serviceOrigin(value, official, { testMode = false } = {}) {
  if (!value) return official
  let url
  try { url = new URL(value) } catch { throw new Error('Invalid APInex service origin') }
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new Error('APInex service origins must not contain credentials, paths, queries, or fragments')
  }
  if (url.origin === official) return official
  // serviceOrigins additionally requires a separate config directory for loopback fixtures.
  if (testMode && /^http:\/\/127\.0\.0\.1:[1-9][0-9]*(?:\/)?$/.test(value) && url.hostname === '127.0.0.1' && url.port) return url.origin
  throw new Error(`Custom APInex service origins are disabled; use ${official}`)
}

export function serviceOrigins(env = process.env) {
  const options = { testMode: env.NODE_ENV === 'test' }
  const origins = {
    api: serviceOrigin(env.APINEX_API_URL, OFFICIAL_API, options),
    site: serviceOrigin(env.APINEX_SITE_URL, OFFICIAL_SITE, options),
  }
  if (origins.api !== OFFICIAL_API || origins.site !== OFFICIAL_SITE) {
    const directory = env.APINEX_TEST_CONFIG_DIR
    if (typeof directory !== 'string' || directory.includes('\0') || !isAbsolute(directory)) {
      throw new Error('Loopback service origins require an absolute APINEX_TEST_CONFIG_DIR for isolated fixture credentials')
    }
    origins.fixtureConfigDir = resolve(directory)
  }
  return origins
}

export function isZeroPriceModel(model) {
  const prices = [model?.dollarsPer1M, model?.outputDollarsPer1M]
  return prices.every((price) => (typeof price === 'number' || (typeof price === 'string' && price.trim() !== '')) && Number(price) === 0)
}

export function modelPriceLabel(model) {
  if (isZeroPriceModel(model)) return 'zero token price · account quotas apply'
  const price = (value) => (value !== null && value !== undefined && value !== '' && Number.isFinite(Number(value)) ? `$${value}` : 'unknown')
  return `${price(model?.dollarsPer1M)}/1M in · ${price(model?.outputDollarsPer1M)}/1M out`
}

export function selectInitialModel(models, requested, configured) {
  const wanted = requested || configured
  if (wanted && (!models.length || models.some((model) => model.id === wanted))) return wanted
  if (requested) throw new Error(`Unknown APInex model "${requested}". Run \`apinex models --refresh\` and choose an exact ID.`)
  const fallback = models.find((model) => model.id === DEFAULT_MODEL && isZeroPriceModel(model)) || models.find(isZeroPriceModel)
  if (fallback) return fallback.id
  const reason = wanted ? `Model "${wanted}" is unavailable.` : 'No model has been explicitly selected.'
  throw new Error(`${reason} No verified zero-price fallback exists. Run \`apinex models --refresh\` and explicitly choose a model with \`apinex use <model-id>\`.`)
}
