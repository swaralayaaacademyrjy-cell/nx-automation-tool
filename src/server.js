import 'dotenv/config'
import crypto from 'node:crypto'
import express from 'express'
import cors from 'cors'
import helmet from 'helmet'
import morgan from 'morgan'
import { createClient } from '@supabase/supabase-js'

const app = express()
const port = Number(process.env.PORT || 3001)
const graphVersion = process.env.META_GRAPH_VERSION || 'v25.0'

const supabase = process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY
  ? createClient(process.env.SUPABASE_URL, process.env.SUPABASE_SERVICE_ROLE_KEY)
  : null

app.use(helmet())
app.use(cors({ origin: process.env.FRONTEND_URL || 'http://localhost:5173', credentials: true }))
app.use('/api/webhooks', express.raw({ type: 'application/json' }))
app.use(express.json({ limit: '2mb' }))
app.use(morgan('combined'))

function timingSafeEqualHex(expected, actual) {
  try {
    const a = Buffer.from(expected, 'hex')
    const b = Buffer.from(actual, 'hex')
    return a.length === b.length && crypto.timingSafeEqual(a, b)
  } catch {
    return false
  }
}

function encryptToken(value) {
  const keyMaterial = process.env.TOKEN_ENCRYPTION_KEY
  if (!keyMaterial) throw new Error('TOKEN_ENCRYPTION_KEY is required')
  const key = keyMaterial.length === 64 && /^[0-9a-f]+$/i.test(keyMaterial)
    ? Buffer.from(keyMaterial, 'hex')
    : Buffer.from(keyMaterial, 'base64')
  if (key.length !== 32) throw new Error('TOKEN_ENCRYPTION_KEY must be 32 bytes')
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const encrypted = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()])
  return `${iv.toString('base64')}.${cipher.getAuthTag().toString('base64')}.${encrypted.toString('base64')}`
}

function decryptToken(payload) {
  const [ivPart, tagPart, encryptedPart] = payload.split('.')
  const keyMaterial = process.env.TOKEN_ENCRYPTION_KEY
  if (!keyMaterial) throw new Error('TOKEN_ENCRYPTION_KEY is required')
  const key = keyMaterial.length === 64 && /^[0-9a-f]+$/i.test(keyMaterial)
    ? Buffer.from(keyMaterial, 'hex')
    : Buffer.from(keyMaterial, 'base64')
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(ivPart, 'base64'))
  decipher.setAuthTag(Buffer.from(tagPart, 'base64'))
  return Buffer.concat([decipher.update(Buffer.from(encryptedPart, 'base64')), decipher.final()]).toString('utf8')
}

async function tenantFromRequest(req, res, next) {
  const tenantId = req.headers['x-tenant-id']
  if (!tenantId) return res.status(400).json({ error: 'x-tenant-id header is required' })
  req.tenantId = tenantId
  next()
}

app.get('/api/health', (_req, res) => res.json({
  ok: true,
  service: 'nx',
  graphVersion,
  supabase: Boolean(supabase),
}))

app.get('/api/workflows', tenantFromRequest, async (req, res) => {
  if (!supabase) return res.json({ data: [], configured: false })
  const { data, error } = await supabase.from('workflows').select('*').eq('tenant_id', req.tenantId)
  if (error) return res.status(400).json({ error: error.message })
  res.json({ data })
})

app.post('/api/workflows', tenantFromRequest, async (req, res) => {
  if (!supabase) return res.status(503).json({ error: 'Supabase is not configured' })
  const { data, error } = await supabase.from('workflows').insert({
    tenant_id: req.tenantId,
    name: req.body.name || 'Untitled flow',
    status: req.body.status || 'draft',
    graph: req.body.graph || { nodes: [], edges: [] },
  }).select().single()
  if (error) return res.status(400).json({ error: error.message })
  res.status(201).json({ data })
})

app.post('/api/integrations/meta/token', tenantFromRequest, async (req, res) => {
  try {
    if (!req.body.access_token) return res.status(400).json({ error: 'access_token is required' })
    const encrypted = encryptToken(req.body.access_token)
    if (supabase) await supabase.from('integrations').upsert({
      tenant_id: req.tenantId,
      provider: 'meta',
      encrypted_credentials: encrypted,
      external_account_id: req.body.page_id || null,
      active: true,
    }, { onConflict: 'tenant_id,provider,external_account_id' })
    res.json({ ok: true })
  } catch (error) {
    res.status(500).json({ error: error.message })
  }
})

app.get('/api/webhooks/meta', (req, res) => {
  const mode = req.query['hub.mode']
  const token = req.query['hub.verify_token']
  const challenge = req.query['hub.challenge']
  if (mode === 'subscribe' && token === process.env.META_VERIFY_TOKEN) return res.status(200).send(challenge)
  res.status(403).json({ error: 'Verification failed' })
})

app.post('/api/webhooks/meta', async (req, res) => {
  const signature = req.headers['x-hub-signature-256']
  if (process.env.META_APP_SECRET) {
    const digest = crypto.createHmac('sha256', process.env.META_APP_SECRET).update(req.body).digest('hex')
    if (!signature || !timingSafeEqualHex(digest, signature.replace(/^sha256=/, ''))) {
      return res.status(401).json({ error: 'Invalid Meta signature' })
    }
  }
  res.sendStatus(200)
  const payload = JSON.parse(req.body.toString('utf8'))
  console.log('Meta webhook received:', payload.object)
})

app.post('/api/webhooks/razorpay', (req, res) => {
  const signature = req.headers['x-razorpay-signature']
  const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from(JSON.stringify(req.body))
  if (process.env.RAZORPAY_WEBHOOK_SECRET) {
    const digest = crypto.createHmac('sha256', process.env.RAZORPAY_WEBHOOK_SECRET).update(rawBody).digest('hex')
    if (!signature || !timingSafeEqualHex(digest, signature)) return res.status(401).json({ error: 'Invalid Razorpay signature' })
  }
  res.sendStatus(200)
  const payload = JSON.parse(rawBody.toString('utf8'))
  console.log('Razorpay event:', payload.event)
})

app.post('/api/ai/reply', tenantFromRequest, async (req, res) => {
  if (!process.env.GEMINI_API_KEY) return res.status(503).json({ error: 'Gemini is not configured' })
  const model = process.env.GEMINI_MODEL || 'gemini-2.5-flash'
  const response = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${process.env.GEMINI_API_KEY}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      systemInstruction: { parts: [{ text: req.body.system_prompt || 'You are a helpful Instagram sales assistant.' }] },
      contents: [{ role: 'user', parts: [{ text: req.body.message || '' }] }],
    }),
  })
  if (!response.ok) return res.status(502).json({ error: 'Gemini request failed', details: await response.text() })
  const result = await response.json()
  res.json({ text: result.candidates?.[0]?.content?.parts?.[0]?.text || '' })
})

app.use((error, _req, res, _next) => {
  console.error(error)
  res.status(500).json({ error: 'Internal server error' })
})

app.listen(port, () => {
  console.log(`nx API listening on http://localhost:${port}`)
})

export { encryptToken, decryptToken }
