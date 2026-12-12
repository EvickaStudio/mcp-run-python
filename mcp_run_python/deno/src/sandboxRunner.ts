// deno-lint-ignore-file no-explicit-any
// Manages isolated, single-use Deno subprocesses for Pyodide code execution.
// Fixes CVE-2026-25905 (Pyodide -> host JS/MCP server escape & tool shadowing)
// and CVE-2026-25904 (SSRF / localhost & internal network access).
import type { LoggingLevel } from '@modelcontextprotocol/sdk/types.js'
import {
  type CodeFile,
  DEFAULT_MAX_OUTPUT_BYTES,
  IPC_PREFIX,
  type RunResult,
  type WorkerEvent,
  type WorkerRequest,
} from './runCode.ts'

export const DEFAULT_TIMEOUT_MS = 30_000
export const DEFAULT_MEMORY_LIMIT_MB = 512

// Blocked whenever networking is enabled in the worker sandbox to mitigate SSRF (CVE-2026-25904).
export const PRIVATE_NET_DENY_LIST: readonly string[] = [
  'localhost',
  '*.localhost',
  '*.local',
  '*.internal',
  'metadata.google.internal',
  'metadata.goog',
  '0.0.0.0/8',
  '127.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '[::1]',
  '[::]',
]

const VALID_LOG_LEVELS: ReadonlySet<string> = new Set([
  'debug',
  'info',
  'notice',
  'warning',
  'error',
  'critical',
  'alert',
  'emergency',
])

// Only cache/temp path environment variables are forwarded to the child process.
// No API keys, credentials, or arbitrary host env vars are ever passed to worker subprocesses.
const SAFE_WORKER_ENV_VARS: readonly string[] = [
  'DENO_DIR',
  'HOME',
  'XDG_CACHE_HOME',
  'LOCALAPPDATA',
  'USERPROFILE',
  'TMPDIR',
  'TMP',
  'TEMP',
]

export interface SandboxOptions {
  deps: string[]
  allowNetworking: boolean
  allowedHosts: string[]
  timeoutMs: number
  maxOutputBytes: number
  memoryLimitMb: number
  prewarm: boolean
}

interface WorkerHandle {
  child: Deno.ChildProcess
  stdinWriter: WritableStreamDefaultWriter<Uint8Array>
  readyPromise: Promise<void>
  prepError?: { output: string[]; error: string }
  setEventHandler: (handler: (event: WorkerEvent) => void) => void
  getStderr: () => string
  stdoutDone: Promise<void>
  stderrDone: Promise<void>
  killAndReap: () => Promise<void>
}

function getSafeWorkerEnv(): Record<string, string> {
  const env: Record<string, string> = {}
  for (const key of SAFE_WORKER_ENV_VARS) {
    try {
      const value = Deno.env.get(key)
      if (value !== undefined) {
        env[key] = value
      }
    } catch {
      // Ignore if env var permission wasn't granted
    }
  }
  return env
}

export function buildWorkerDenoArgs(options: SandboxOptions): string[] {
  const args: string[] = [
    'run',
    '--no-prompt',
    '--cached-only',
    '--node-modules-dir=auto',
    '--allow-read=./node_modules,./src',
    '--deny-write',
    '--deny-env',
    '--deny-run',
    '--deny-ffi',
    '--deny-sys',
  ]

  if (options.allowNetworking) {
    if (options.allowedHosts.length > 0) {
      args.push(`--allow-net=${options.allowedHosts.join(',')}`)
    } else {
      args.push('--allow-net')
    }
    args.push(`--deny-net=${PRIVATE_NET_DENY_LIST.join(',')}`)
  } else {
    args.push('--deny-net')
  }

  if (options.memoryLimitMb > 0) {
    const wasmMaxPages = options.memoryLimitMb * 16 // 1 WASM page = 64 KiB
    args.push(`--v8-flags=--max-old-space-size=${options.memoryLimitMb},--wasm-max-mem-pages=${wasmMaxPages}`)
  }

  args.push('src/worker.ts')
  if (options.deps.length > 0) {
    args.push(`--deps=${options.deps.join(',')}`)
  }

  return args
}

function isValidRunResult(value: unknown): value is RunResult {
  if (!value || typeof value !== 'object') return false
  const obj = value as Record<string, unknown>
  if (!Array.isArray(obj.output) || !obj.output.every((item) => typeof item === 'string')) {
    return false
  }
  if (obj.status === 'success') {
    return obj.returnValueJson === undefined || obj.returnValueJson === null || typeof obj.returnValueJson === 'string'
  }
  if (obj.status === 'install-error' || obj.status === 'run-error') {
    return typeof obj.error === 'string'
  }
  return false
}

export class SandboxRunner {
  private readonly options: SandboxOptions
  private warmWorker?: WorkerHandle
  private readonly activeWorkers: Set<WorkerHandle> = new Set()
  private closed = false

  constructor(options: Partial<SandboxOptions> & { deps: string[] }) {
    this.options = {
      deps: options.deps,
      allowNetworking: options.allowNetworking ?? false,
      allowedHosts: options.allowedHosts ?? [],
      timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      maxOutputBytes: options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES,
      memoryLimitMb: options.memoryLimitMb ?? DEFAULT_MEMORY_LIMIT_MB,
      prewarm: options.prewarm ?? true,
    }
    if (this.options.prewarm) {
      this.ensureWarmWorker()
    }
  }

  private ensureWarmWorker(): void {
    if (this.closed || !this.options.prewarm || this.warmWorker) {
      return
    }
    const handle = this.spawnWorker()
    this.warmWorker = handle
    // Prevent unhandled rejections if the warm worker exits before being claimed.
    handle.readyPromise.catch(() => {
      if (this.warmWorker === handle) {
        this.warmWorker = undefined
      }
    })
  }

  private spawnWorker(): WorkerHandle {
    const command = new Deno.Command(Deno.execPath(), {
      args: buildWorkerDenoArgs(this.options),
      stdin: 'piped',
      stdout: 'piped',
      stderr: 'piped',
      clearEnv: true,
      env: getSafeWorkerEnv(),
    })

    const child = command.spawn()
    const stdinWriter = child.stdin.getWriter()

    let eventHandler: ((event: WorkerEvent) => void) | undefined
    let resolveReady!: () => void
    let rejectReady!: (err: Error) => void
    let settledReady = false
    const readyPromise = new Promise<void>((resolve, reject) => {
      resolveReady = resolve
      rejectReady = reject
    })

    const stderrChunks: string[] = []
    let stderrBytes = 0
    const MAX_STDERR_BYTES = 65_536

    const stderrDone = (async () => {
      const decoder = new TextDecoder()
      try {
        for await (const chunk of child.stderr) {
          if (stderrBytes < MAX_STDERR_BYTES) {
            const text = decoder.decode(chunk, { stream: true })
            stderrChunks.push(text)
            stderrBytes += chunk.byteLength
          }
        }
      } catch {
        // Ignore pipe read errors on kill
      }
    })()

    const handle: WorkerHandle = {
      child,
      stdinWriter,
      readyPromise,
      setEventHandler: (fn) => {
        eventHandler = fn
      },
      getStderr: () => stderrChunks.join('').trim(),
      stdoutDone: Promise.resolve(),
      stderrDone,
      killAndReap: async () => {
        try {
          await stdinWriter.close()
        } catch {
          // Ignore if already closed
        }
        try {
          child.kill('SIGKILL')
        } catch {
          // Ignore if already exited
        }
        try {
          await child.status
        } catch {
          // Ignore
        }
      },
    }

    handle.stdoutDone = (async () => {
      const decoder = new TextDecoder()
      let buffer = ''
      const maxLineBytes = Math.max(this.options.maxOutputBytes * 2, 4_194_304)
      try {
        for await (const chunk of child.stdout) {
          buffer += decoder.decode(chunk, { stream: true })
          let newlineIdx = buffer.indexOf('\n')
          while (newlineIdx !== -1) {
            const line = buffer.slice(0, newlineIdx)
            buffer = buffer.slice(newlineIdx + 1)
            this.processIpcLine(line, handle, () => eventHandler, () => {
              if (!settledReady) {
                settledReady = true
                resolveReady()
              }
            })
            newlineIdx = buffer.indexOf('\n')
          }
          if (buffer.length > maxLineBytes) {
            try {
              child.kill('SIGKILL')
            } catch {
              // Ignore
            }
            break
          }
        }
        if (buffer.length > 0 && buffer.length <= maxLineBytes) {
          this.processIpcLine(buffer, handle, () => eventHandler, () => {
            if (!settledReady) {
              settledReady = true
              resolveReady()
            }
          })
        }
      } catch {
        // Ignore pipe read errors when killed
      } finally {
        if (!settledReady) {
          settledReady = true
          rejectReady(new Error(handle.getStderr() || 'Sandbox worker exited before becoming ready'))
        }
      }
    })()

    return handle
  }

  private processIpcLine(
    line: string,
    handle: WorkerHandle,
    getHandler: () => ((event: WorkerEvent) => void) | undefined,
    markReady: () => void,
  ): void {
    if (!line.startsWith(IPC_PREFIX)) {
      return
    }
    const rawJson = line.slice(IPC_PREFIX.length)
    let parsed: unknown
    try {
      parsed = JSON.parse(rawJson)
    } catch {
      return
    }
    if (!parsed || typeof parsed !== 'object') {
      return
    }
    const event = parsed as Record<string, unknown>
    if (event.type === 'ready') {
      markReady()
      return
    }
    if (event.type === 'prep-error' && typeof event.error === 'string' && Array.isArray(event.output)) {
      handle.prepError = {
        output: event.output.filter((item): item is string => typeof item === 'string'),
        error: event.error,
      }
      markReady()
      return
    }
    const handler = getHandler()
    if (!handler) {
      return
    }
    if (event.type === 'log' && typeof event.level === 'string' && typeof event.data === 'string') {
      if (VALID_LOG_LEVELS.has(event.level)) {
        handler({ type: 'log', level: event.level as LoggingLevel, data: event.data })
      }
      return
    }
    if (event.type === 'result' && isValidRunResult(event.result)) {
      const normalized: RunResult = event.result.status === 'success'
        ? { ...event.result, returnValueJson: event.result.returnValueJson ?? null }
        : event.result
      handler({ type: 'result', result: normalized })
    }
  }

  async run(
    log: (level: LoggingLevel, data: string) => void,
    file: CodeFile,
    globals?: Record<string, any>,
    alwaysReturnJson: boolean = false,
  ): Promise<RunResult> {
    if (this.closed) {
      return {
        status: 'run-error',
        output: [],
        error: 'Sandbox runner is closed',
      }
    }

    // Claim the pre-warmed worker (never reused) or spawn a fresh one.
    const worker = this.warmWorker ?? this.spawnWorker()
    this.warmWorker = undefined
    this.activeWorkers.add(worker)

    // Start warming a brand-new replacement worker for the next call.
    if (this.options.prewarm && !this.closed) {
      this.ensureWarmWorker()
    }

    const streamedOutput: string[] = []
    let streamedBytes = 0
    let timedOut = false
    let outputLimitExceeded = false
    let finalResult: RunResult | undefined
    let timeoutId: ReturnType<typeof setTimeout> | undefined

    try {
      // Wait for worker readiness, bounded by a generous startup timeout.
      const startupTimeoutMs = Math.max(this.options.timeoutMs, 60_000)
      await new Promise<void>((resolve, reject) => {
        const startTimer = setTimeout(() => {
          reject(new Error(`Sandbox worker startup timed out after ${startupTimeoutMs}ms`))
        }, startupTimeoutMs)
        worker.readyPromise.then(
          () => {
            clearTimeout(startTimer)
            resolve()
          },
          (err) => {
            clearTimeout(startTimer)
            reject(err)
          },
        )
      })

      if (worker.prepError) {
        return {
          status: 'install-error',
          output: worker.prepError.output,
          error: worker.prepError.error,
        }
      }

      let resolveResult!: (result: RunResult) => void
      const resultPromise = new Promise<RunResult>((resolve) => {
        resolveResult = resolve
      })

      worker.setEventHandler((event) => {
        if (finalResult) return
        if (event.type === 'log') {
          const msgBytes = new TextEncoder().encode(event.data).length + 1
          if (streamedBytes + msgBytes > this.options.maxOutputBytes) {
            if (!outputLimitExceeded) {
              outputLimitExceeded = true
              finalResult = {
                status: 'run-error',
                output: streamedOutput,
                error: `Output exceeded maximum limit of ${this.options.maxOutputBytes} bytes`,
              }
              try {
                worker.child.kill('SIGKILL')
              } catch {
                // Ignore
              }
              resolveResult(finalResult)
            }
            return
          }
          streamedBytes += msgBytes
          if (event.level === 'info' || event.level === 'warning') {
            streamedOutput.push(event.data)
          }
          log(event.level, event.data)
        } else if (event.type === 'result') {
          finalResult = event.result
          resolveResult(event.result)
        }
      })

      // Start execution wall-clock timer right before dispatching code.
      timeoutId = setTimeout(() => {
        if (!finalResult) {
          timedOut = true
          try {
            worker.child.kill('SIGKILL')
          } catch {
            // Ignore
          }
          finalResult = {
            status: 'run-error',
            output: streamedOutput,
            error: `Execution timed out after ${this.options.timeoutMs}ms`,
          }
          resolveResult(finalResult)
        }
      }, this.options.timeoutMs)

      // Send the single request over stdin and close stdin.
      const payload: WorkerRequest = {
        file,
        globals,
        alwaysReturnJson,
        maxOutputBytes: this.options.maxOutputBytes,
      }
      await worker.stdinWriter.write(new TextEncoder().encode(JSON.stringify(payload)))
      await worker.stdinWriter.close()

      // Wait for either the IPC result or unexpected process termination (e.g., OOM/crash).
      const exitFallback = Promise.all([worker.stdoutDone, worker.stderrDone, worker.child.status]).then(
        ([, , status]): RunResult => {
          if (finalResult) return finalResult
          if (timedOut) {
            return {
              status: 'run-error',
              output: streamedOutput,
              error: `Execution timed out after ${this.options.timeoutMs}ms`,
            }
          }
          const stderrText = worker.getStderr()
          const detail = stderrText ? `: ${stderrText.slice(0, 1000)}` : ''
          return {
            status: 'run-error',
            output: streamedOutput,
            error: `Sandbox worker terminated unexpectedly (code=${status.code}, signal=${
              status.signal ?? 'none'
            })${detail}`,
          }
        },
      )

      return await Promise.race([resultPromise, exitFallback])
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err)
      return {
        status: 'run-error',
        output: streamedOutput,
        error: message,
      }
    } finally {
      if (timeoutId !== undefined) {
        clearTimeout(timeoutId)
      }
      this.activeWorkers.delete(worker)
      // Unconditionally kill and reap the worker so it can never be reused or leak.
      await worker.killAndReap()
    }
  }

  async close(): Promise<void> {
    this.closed = true
    const toKill: WorkerHandle[] = []
    if (this.warmWorker) {
      toKill.push(this.warmWorker)
      this.warmWorker = undefined
    }
    for (const worker of this.activeWorkers) {
      toKill.push(worker)
    }
    this.activeWorkers.clear()
    await Promise.all(toKill.map((w) => w.killAndReap()))
  }
}
