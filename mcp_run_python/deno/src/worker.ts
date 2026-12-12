// Disposable, single-use Pyodide execution worker subprocess.
// Runs in an isolated OS process and V8 isolate with minimal Deno permissions
// so untrusted Python/Pyodide code cannot access or tamper with the MCP server.
import './polyfill.ts'
import { parseArgs } from '@std/cli/parse-args'
import type { LoggingLevel } from '@modelcontextprotocol/sdk/types.js'
import { IPC_PREFIX, RunCode, type WorkerEvent, type WorkerRequest } from './runCode.ts'

const encoder = new TextEncoder()
const writeSync = Deno.stdout.writeSync.bind(Deno.stdout)

function writeAllSync(data: Uint8Array): void {
  let offset = 0
  while (offset < data.length) {
    const written = writeSync(data.subarray(offset))
    if (written <= 0) {
      break
    }
    offset += written
  }
}

function emitEvent(event: WorkerEvent): void {
  writeAllSync(encoder.encode(`${IPC_PREFIX}${JSON.stringify(event)}\n`))
}

async function main(): Promise<void> {
  const flags = parseArgs(Deno.args, {
    string: ['deps'],
  })
  const deps = flags.deps ? flags.deps.split(',').filter((d) => d.length > 0) : []

  const runCode = new RunCode()

  // Warm up Pyodide and load pre-installed packages offline before accepting a single request.
  const prepRun = await runCode.run(deps, () => {}, undefined, undefined, false, { offline: true })
  if (prepRun.status === 'install-error') {
    emitEvent({
      type: 'prep-error',
      output: prepRun.output,
      error: prepRun.error,
    })
    Deno.exit(0)
  }

  emitEvent({ type: 'ready' })

  // Read exactly one execution request from stdin (EOF-terminated).
  const rawInput = await new Response(Deno.stdin.readable).text()
  if (!rawInput.trim()) {
    Deno.exit(0)
  }

  const request = JSON.parse(rawInput) as WorkerRequest
  if (typeof request.maxOutputBytes === 'number' && request.maxOutputBytes > 0) {
    runCode.setMaxOutputBytes(request.maxOutputBytes)
  }

  const result = await runCode.run(
    deps,
    (level: LoggingLevel, data: string) => {
      emitEvent({ type: 'log', level, data })
    },
    request.file,
    request.globals,
    request.alwaysReturnJson,
  )

  emitEvent({ type: 'result', result })
  Deno.exit(0)
}

await main()
