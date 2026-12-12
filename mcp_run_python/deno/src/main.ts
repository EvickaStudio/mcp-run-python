// deno-lint-ignore-file no-explicit-any
/// <reference types="npm:@types/node@22.12.0" />

import './polyfill.ts'
import http from 'node:http'
import { randomUUID } from 'node:crypto'
import { parseArgs } from '@std/cli/parse-args'
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js'
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js'
import { isInitializeRequest, type LoggingLevel, SetLevelRequestSchema } from '@modelcontextprotocol/sdk/types.js'
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js'
import { z } from 'zod'

import { asJson, asXml, DEFAULT_MAX_OUTPUT_BYTES, RunCode } from './runCode.ts'
import { DEFAULT_MEMORY_LIMIT_MB, DEFAULT_TIMEOUT_MS, type SandboxOptions, SandboxRunner } from './sandboxRunner.ts'
import { Buffer } from 'node:buffer'

const VERSION = '0.1.0'
const MAX_HTTP_BODY_BYTES = 2 * 1024 * 1024 // 2 MiB
const MAX_STATEFUL_SESSIONS = 100
const SESSION_IDLE_TTL_MS = 30 * 60 * 1000 // 30 minutes
const SESSION_SWEEP_INTERVAL_MS = 60 * 1000 // 1 minute

class HttpRequestError extends Error {
  constructor(
    public readonly status: number,
    public readonly rpcCode: number,
    message: string,
  ) {
    super(message)
  }
}

function parsePositiveInt(raw: string | undefined, fallback: number, allowZero = false): number {
  if (raw === undefined || raw === '') return fallback
  const parsed = Number.parseInt(raw, 10)
  if (Number.isNaN(parsed) || (allowZero ? parsed < 0 : parsed <= 0)) {
    throw new Error(`Invalid numeric option value: ${raw}`)
  }
  return parsed
}

export async function main() {
  const { args } = Deno
  const flags = parseArgs(Deno.args, {
    string: [
      'deps',
      'return-mode',
      'port',
      'host',
      'allowed-hosts',
      'timeout-ms',
      'max-output-bytes',
      'memory-limit-mb',
    ],
    boolean: ['allow-networking', 'no-prewarm'],
    default: {
      port: '3001',
      host: '127.0.0.1',
      'return-mode': 'xml',
      'allow-networking': false,
      'no-prewarm': false,
    },
  })
  const deps = flags.deps ? flags.deps.split(',').filter((d) => d.length > 0) : []
  const allowedHosts = flags['allowed-hosts']
    ? flags['allowed-hosts'].split(',').map((h) => h.trim()).filter((h) => h.length > 0)
    : []
  const sandboxOptions: SandboxOptions = {
    deps,
    allowNetworking: Boolean(flags['allow-networking']),
    allowedHosts,
    timeoutMs: parsePositiveInt(flags['timeout-ms'], DEFAULT_TIMEOUT_MS),
    maxOutputBytes: parsePositiveInt(flags['max-output-bytes'], DEFAULT_MAX_OUTPUT_BYTES),
    memoryLimitMb: parsePositiveInt(flags['memory-limit-mb'], DEFAULT_MEMORY_LIMIT_MB, true),
    prewarm: !flags['no-prewarm'],
  }

  if (args.length >= 1) {
    if (args[0] === 'stdio') {
      await runStdio(sandboxOptions, flags['return-mode'])
      return
    } else if (args[0] === 'streamable_http') {
      const port = parsePositiveInt(flags.port, 3001)
      runStreamableHttp(flags.host, port, sandboxOptions, flags['return-mode'], false)
      return
    } else if (args[0] === 'streamable_http_stateless') {
      const port = parsePositiveInt(flags.port, 3001)
      runStreamableHttp(flags.host, port, sandboxOptions, flags['return-mode'], true)
      return
    } else if (args[0] === 'example') {
      await example({ ...sandboxOptions, prewarm: false })
      return
    } else if (args[0] === 'noop') {
      await installDeps(deps)
      return
    }
  }
  console.error(
    `\
Invalid arguments: ${args.join(' ')}

Usage: deno ... src/main.ts [stdio|streamable_http|streamable_http_stateless|example|noop]

options:
--host <host>                  Host interface to bind HTTP server on (default: 127.0.0.1)
--port <port>                  Port to run the HTTP server on (default: 3001)
--deps <deps>                  Comma separated list of dependencies to install
--return-mode <xml/json>       Return mode for output data (default: xml)
--allow-networking             Allow outbound public networking inside sandbox (private/loopback blocked)
--allowed-hosts <hosts>        Comma separated allowlist of hosts when networking is enabled
--timeout-ms <ms>              Per-execution timeout in milliseconds (default: ${DEFAULT_TIMEOUT_MS})
--max-output-bytes <bytes>     Maximum stdout/stderr bytes per execution (default: ${DEFAULT_MAX_OUTPUT_BYTES})
--memory-limit-mb <mb>         V8 memory limit per worker subprocess in MB (default: ${DEFAULT_MEMORY_LIMIT_MB})
--no-prewarm                   Disable background pre-warming of the next disposable worker`,
  )
  Deno.exit(1)
}

/*
 * Create an MCP server with the `run_python_code` tool registered.
 * Code execution is delegated to an isolated disposable subprocess via SandboxRunner
 * so untrusted Python/Pyodide code can never access or tamper with this MCP server.
 */
function createServer(runner: SandboxRunner, returnMode: string): McpServer {
  const server = new McpServer(
    {
      name: 'MCP Run Python',
      version: VERSION,
    },
    {
      instructions: 'Call the "run_python_code" tool with the Python code to run.',
      capabilities: {
        logging: {},
      },
    },
  )

  const toolDescription = `Tool to execute Python code and return stdout, stderr, and return value.

The code may be async, and the value on the last line will be returned as the return value.

The code will be executed with Python 3.13.
`

  let setLogLevel: LoggingLevel = 'emergency'

  server.server.setRequestHandler(SetLevelRequestSchema, (request: { params: { level: LoggingLevel } }) => {
    setLogLevel = request.params.level
    return {}
  })

  server.registerTool(
    'run_python_code',
    {
      title: 'Run Python code',
      description: toolDescription,
      inputSchema: {
        python_code: z.string().describe('Python code to run'),
        global_variables: z.record(z.string(), z.any()).default({}).describe(
          'Map of global variables in context when the code is executed',
        ),
      },
    },
    async ({ python_code, global_variables }: { python_code: string; global_variables: Record<string, any> }) => {
      const logPromises: Promise<void>[] = []
      const result = await runner.run(
        (level, data) => {
          if (LogLevels.indexOf(level) >= LogLevels.indexOf(setLogLevel)) {
            logPromises.push(server.server.sendLoggingMessage({ level, data }))
          }
        },
        { name: 'main.py', content: python_code },
        global_variables,
        returnMode !== 'xml',
      )
      await Promise.all(logPromises)
      return {
        content: [{ type: 'text', text: returnMode === 'xml' ? asXml(result) : asJson(result) }],
      }
    },
  )
  return server
}

/*
 * HTTP security helpers: DNS rebinding (Host) & cross-origin (Origin) validation,
 * bounded body reads, and safe JSON parsing.
 */
function buildAllowedHostnames(bindHost: string): ReadonlySet<string> {
  const allowed = new Set<string>(['localhost', '127.0.0.1', '[::1]', '::1'])
  const normalized = bindHost.trim().toLowerCase()
  if (normalized && normalized !== '0.0.0.0' && normalized !== '::') {
    allowed.add(normalized)
    if (normalized.includes(':') && !normalized.startsWith('[')) {
      allowed.add(`[${normalized}]`)
    }
  }
  return allowed
}

function extractHostnameFromHostHeader(hostHeader: string): string | null {
  try {
    const parsed = new URL(`http://${hostHeader}`)
    return parsed.hostname.toLowerCase()
  } catch {
    return null
  }
}

function validateHttpRequestHeaders(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  bindHost: string,
  allowedHostnames: ReadonlySet<string>,
): boolean {
  const isWildcardBind = bindHost === '0.0.0.0' || bindHost === '::'
  if (!isWildcardBind) {
    const hostHeader = req.headers.host
    if (!hostHeader) {
      req.resume()
      res.setHeader('Connection', 'close')
      httpSetJsonResponse(res, 403, 'Forbidden: Missing Host header', -32000)
      return false
    }
    const hostname = extractHostnameFromHostHeader(hostHeader)
    if (!hostname || !allowedHostnames.has(hostname)) {
      req.resume()
      res.setHeader('Connection', 'close')
      httpSetJsonResponse(res, 403, 'Forbidden: Invalid Host header', -32000)
      return false
    }
  }

  const originHeader = req.headers.origin
  if (originHeader) {
    try {
      const originUrl = new URL(originHeader)
      const originHostname = originUrl.hostname.toLowerCase()
      if (!isWildcardBind && !allowedHostnames.has(originHostname)) {
        req.resume()
        res.setHeader('Connection', 'close')
        httpSetJsonResponse(res, 403, 'Forbidden: Untrusted Origin header', -32000)
        return false
      }
    } catch {
      req.resume()
      res.setHeader('Connection', 'close')
      httpSetJsonResponse(res, 403, 'Forbidden: Invalid Origin header', -32000)
      return false
    }
  }

  return true
}

function httpGetUrl(req: http.IncomingMessage): URL {
  return new URL(
    req.url ?? '',
    `http://${req.headers.host ?? 'localhost'}`,
  )
}

function httpGetBody(req: http.IncomingMessage, maxBytes: number = MAX_HTTP_BODY_BYTES): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const bodyParts: Buffer[] = []
    let totalBytes = 0
    let settled = false

    const fail = (err: Error) => {
      if (!settled) {
        settled = true
        reject(err)
      }
    }

    req.on('error', (err) => {
      fail(new HttpRequestError(400, -32700, `Request error: ${err.message}`))
    })

    req.on('data', (chunk: Buffer | Uint8Array | string) => {
      if (settled) return
      const buf = typeof chunk === 'string' ? Buffer.from(chunk) : Buffer.from(chunk)
      totalBytes += buf.length
      if (totalBytes > maxBytes) {
        req.resume()
        fail(new HttpRequestError(413, -32000, `Request body exceeds maximum size of ${maxBytes} bytes`))
        return
      }
      bodyParts.push(buf)
    })

    req.on('end', () => {
      if (settled) return
      const raw = Buffer.concat(bodyParts).toString('utf8')
      try {
        const parsed = JSON.parse(raw)
        settled = true
        resolve(parsed)
      } catch {
        fail(new HttpRequestError(400, -32700, 'Parse error: Invalid JSON request body'))
      }
    })
  })
}

function httpSetTextResponse(res: http.ServerResponse, status: number, text: string) {
  res.setHeader('Content-Type', 'text/plain')
  res.statusCode = status
  res.end(`${text}\n`)
}

function httpSetJsonResponse(res: http.ServerResponse, status: number, text: string, code: number) {
  res.setHeader('Content-Type', 'application/json')
  res.statusCode = status
  res.write(JSON.stringify({
    jsonrpc: '2.0',
    error: {
      code: code,
      message: text,
    },
    id: null,
  }))
  res.end()
}

function registerShutdownHandlers(onShutdown: () => Promise<void>): void {
  let shuttingDown = false
  const handleSignal = () => {
    if (shuttingDown) return
    shuttingDown = true
    onShutdown().finally(() => {
      Deno.exit(0)
    })
  }
  try {
    Deno.addSignalListener('SIGINT', handleSignal)
    if (Deno.build.os !== 'windows') {
      Deno.addSignalListener('SIGTERM', handleSignal)
    }
  } catch {
    // Ignore on platforms/environments where signal listeners are unavailable
  }
}

/*
 * Run the MCP server using the Streamable HTTP transport
 */
function runStreamableHttp(
  host: string,
  port: number,
  sandboxOptions: SandboxOptions,
  returnMode: string,
  stateless: boolean,
): void {
  const runner = new SandboxRunner(sandboxOptions)
  const allowedHostnames = buildAllowedHostnames(host)
  const { server, cleanup } = (stateless ? createStatelessHttpServer : createStatefulHttpServer)(
    runner,
    returnMode,
    host,
    allowedHostnames,
  )

  registerShutdownHandlers(async () => {
    cleanup()
    server.close()
    await runner.close()
  })

  server.listen(port, host, () => {
    console.log(`Listening on ${host}:${port}`)
  })
}

function createStatelessHttpServer(
  runner: SandboxRunner,
  returnMode: string,
  bindHost: string,
  allowedHostnames: ReadonlySet<string>,
): { server: http.Server; cleanup: () => void } {
  const server = http.createServer(async (req, res) => {
    if (!validateHttpRequestHeaders(req, res, bindHost, allowedHostnames)) {
      return
    }
    const url = httpGetUrl(req)

    if (url.pathname !== '/mcp') {
      httpSetTextResponse(res, 404, 'Page not found')
      return
    }

    try {
      const mcpServer = createServer(runner, returnMode)
      const transport: StreamableHTTPServerTransport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
      })

      res.on('close', () => {
        transport.close()
        mcpServer.close()
      })

      await mcpServer.connect(transport)

      const body = req.method === 'POST' ? await httpGetBody(req) : undefined
      await transport.handleRequest(req, res, body)
    } catch (error) {
      if (error instanceof HttpRequestError) {
        if (!res.headersSent) {
          if (error.status === 413) {
            res.setHeader('Connection', 'close')
          }
          httpSetJsonResponse(res, error.status, error.message, error.rpcCode)
        }
        return
      }
      console.error('Error handling MCP request:', error)
      if (!res.headersSent) {
        httpSetJsonResponse(res, 500, 'Internal server error', -32603)
      }
    }
  })

  return { server, cleanup: () => {} }
}

interface StatefulSession {
  transport: StreamableHTTPServerTransport
  mcpServer: McpServer
  lastActivity: number
}

function createStatefulHttpServer(
  runner: SandboxRunner,
  returnMode: string,
  bindHost: string,
  allowedHostnames: ReadonlySet<string>,
): { server: http.Server; cleanup: () => void } {
  // Use a Map (never a plain object) to prevent prototype property lookup issues,
  // and give each session its own McpServer instance to prevent cross-session state leaks.
  const sessions = new Map<string, StatefulSession>()

  const evictExpiredSessions = () => {
    const now = Date.now()
    for (const [id, session] of sessions.entries()) {
      if (now - session.lastActivity > SESSION_IDLE_TTL_MS) {
        sessions.delete(id)
        session.transport.close()
        session.mcpServer.close()
      }
    }
  }

  const sweepTimer = setInterval(evictExpiredSessions, SESSION_SWEEP_INTERVAL_MS)

  const server = http.createServer(async (req, res) => {
    try {
      if (!validateHttpRequestHeaders(req, res, bindHost, allowedHostnames)) {
        return
      }
      const url = httpGetUrl(req)
      let pathMatch = false
      const match = (method: string, path: string): boolean => {
        if (url.pathname === path) {
          pathMatch = true
          return req.method === method
        }
        return false
      }

      // Reusable handler for GET and DELETE requests
      const handleSessionRequest = async () => {
        const sessionId = req.headers['mcp-session-id'] as string | undefined
        const session = sessionId ? sessions.get(sessionId) : undefined
        if (!session) {
          httpSetTextResponse(res, 400, 'Invalid or missing session ID')
          return
        }
        session.lastActivity = Date.now()
        await session.transport.handleRequest(req, res)
      }

      // Handle different request methods and paths
      if (match('POST', '/mcp')) {
        const sessionId = req.headers['mcp-session-id'] as string | undefined
        const body = await httpGetBody(req)
        let session: StatefulSession

        const existing = sessionId ? sessions.get(sessionId) : undefined
        if (existing) {
          session = existing
          session.lastActivity = Date.now()
        } else if (!sessionId && isInitializeRequest(body)) {
          evictExpiredSessions()
          if (sessions.size >= MAX_STATEFUL_SESSIONS) {
            httpSetJsonResponse(res, 503, 'Too many active sessions', -32000)
            return
          }
          const mcpServer = createServer(runner, returnMode)
          const transport = new StreamableHTTPServerTransport({
            sessionIdGenerator: () => randomUUID(),
            onsessioninitialized: (newSessionId: string) => {
              sessions.set(newSessionId, {
                transport,
                mcpServer,
                lastActivity: Date.now(),
              })
            },
          })

          transport.onclose = () => {
            if (transport.sessionId) {
              sessions.delete(transport.sessionId)
            }
            mcpServer.close()
          }

          await mcpServer.connect(transport)
          session = { transport, mcpServer, lastActivity: Date.now() }
        } else {
          httpSetJsonResponse(res, 400, 'Bad Request: No valid session ID provided', -32000)
          return
        }

        await session.transport.handleRequest(req, res, body)
      } else if (match('GET', '/mcp')) {
        await handleSessionRequest()
      } else if (match('DELETE', '/mcp')) {
        await handleSessionRequest()
      } else if (pathMatch) {
        httpSetTextResponse(res, 405, 'Method not allowed')
      } else {
        httpSetTextResponse(res, 404, 'Page not found')
      }
    } catch (error) {
      if (error instanceof HttpRequestError) {
        if (!res.headersSent) {
          if (error.status === 413) {
            res.setHeader('Connection', 'close')
          }
          httpSetJsonResponse(res, error.status, error.message, error.rpcCode)
        }
        return
      }
      console.error('Error handling stateful MCP request:', error)
      if (!res.headersSent) {
        httpSetJsonResponse(res, 500, 'Internal server error', -32603)
      }
    }
  })

  const cleanup = () => {
    clearInterval(sweepTimer)
    for (const session of sessions.values()) {
      session.transport.close()
      session.mcpServer.close()
    }
    sessions.clear()
  }

  return { server, cleanup }
}

/*
 * Run the MCP server using the Stdio transport.
 */
async function runStdio(sandboxOptions: SandboxOptions, returnMode: string) {
  const runner = new SandboxRunner(sandboxOptions)
  const mcpServer = createServer(runner, returnMode)
  const transport = new StdioServerTransport()

  const origOnClose = transport.onclose
  transport.onclose = () => {
    origOnClose?.()
    runner.close()
  }

  registerShutdownHandlers(async () => {
    await transport.close()
    await mcpServer.close()
    await runner.close()
  })

  await mcpServer.connect(transport)
}

/*
 * Run pyodide to download and install dependencies during environment preparation.
 */
async function installDeps(deps: string[]) {
  const runCode = new RunCode()
  const result = await runCode.run(
    deps,
    (level, data) => console.error(`${level}|${data}`),
    undefined,
    undefined,
    false,
    { saveOfflineCache: true },
  )
  if (result.status !== 'success') {
    console.error('error|Failed to install dependencies')
    Deno.exit(1)
  }
}

/*
 * Run a short example script that requires numpy inside the isolated sandbox worker.
 */
async function example(sandboxOptions: SandboxOptions) {
  console.error(
    `Running example script for MCP Run Python version ${VERSION}...`,
  )
  const code = `
import numpy
a = numpy.array([1, 2, 3])
print('numpy array:', a)
a
`
  const runner = new SandboxRunner(sandboxOptions)
  try {
    const result = await runner.run(
      (level, data) => console.warn(`${level}: ${data}`),
      { name: 'example.py', content: code },
    )
    console.log('Tool return value:')
    console.log(asXml(result))
    if (result.status !== 'success') {
      Deno.exit(1)
    }
  } finally {
    await runner.close()
  }
}

// list of log levels to use for level comparison
const LogLevels: LoggingLevel[] = [
  'debug',
  'info',
  'notice',
  'warning',
  'error',
  'critical',
  'alert',
  'emergency',
]

await main()
