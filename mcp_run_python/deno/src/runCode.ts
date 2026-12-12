// deno-lint-ignore-file no-explicit-any
import { loadPyodide, type PyodideInterface } from 'pyodide'
import { preparePythonCode } from './prepareEnvCode.ts'
import type { LoggingLevel } from '@modelcontextprotocol/sdk/types.js'

export const IPC_PREFIX = '__MCP_RUN_PY_IPC__:'
export const DEFAULT_MAX_OUTPUT_BYTES = 1_048_576 // 1 MiB
export const OFFLINE_MANIFEST_PATH = './node_modules/_mcp_manifest.json'
export const OFFLINE_SITE_PACKAGES_PATH = './node_modules/_mcp_site_packages.zip'

export interface OfflineManifest {
  builtinPackages: string[]
}

export interface CodeFile {
  name: string
  content: string
}

export interface RunSuccess {
  status: 'success'
  output: string[]
  returnValueJson: string | null
}

export interface RunError {
  status: 'install-error' | 'run-error'
  output: string[]
  error: string
}

export type RunResult = RunSuccess | RunError

export interface WorkerRequest {
  file: CodeFile
  globals?: Record<string, any>
  alwaysReturnJson: boolean
  maxOutputBytes: number
}

export type WorkerEvent =
  | { type: 'ready' }
  | { type: 'prep-error'; output: string[]; error: string }
  | { type: 'log'; level: LoggingLevel; data: string }
  | { type: 'result'; result: RunResult }

interface PrepResult {
  pyodide: PyodideInterface
  preparePyEnv: PreparePyEnv
  sys: any
  prepareStatus: PrepareSuccess | PrepareError
}

export class RunCode {
  private output: string[] = []
  private outputBytes = 0
  private outputTruncated = false
  private maxOutputBytes: number = DEFAULT_MAX_OUTPUT_BYTES
  private logCallback: (level: LoggingLevel, data: string) => void = () => {}
  private pyodide?: PyodideInterface
  private preparePyEnv?: PreparePyEnv
  private prepPromise?: Promise<PrepResult>

  setMaxOutputBytes(maxOutputBytes: number): void {
    this.maxOutputBytes = maxOutputBytes
  }

  setLogCallback(log: (level: LoggingLevel, data: string) => void): void {
    this.logCallback = log
  }

  private pushOutput(msg: string): void {
    const msgBytes = new TextEncoder().encode(msg).length + 1
    if (this.outputBytes + msgBytes > this.maxOutputBytes) {
      if (!this.outputTruncated) {
        this.outputTruncated = true
        this.output.push(`[output truncated: exceeded ${this.maxOutputBytes} bytes]`)
      }
      return
    }
    this.outputBytes += msgBytes
    this.output.push(msg)
  }

  async run(
    dependencies: string[],
    log: (level: LoggingLevel, data: string) => void,
    file?: CodeFile,
    globals?: Record<string, any>,
    alwaysReturnJson: boolean = false,
    options?: { offline?: boolean; saveOfflineCache?: boolean },
  ): Promise<RunResult> {
    this.logCallback = log
    let pyodide: PyodideInterface
    let sys: any
    let prepareStatus: PrepareSuccess | PrepareError | undefined
    let preparePyEnv: PreparePyEnv
    if (this.pyodide && this.preparePyEnv) {
      pyodide = this.pyodide
      preparePyEnv = this.preparePyEnv
      sys = pyodide.pyimport('sys')
    } else {
      if (!this.prepPromise) {
        this.prepPromise = this.prepEnv(dependencies, options)
      }
      const prep = await this.prepPromise
      this.pyodide = prep.pyodide
      this.preparePyEnv = prep.preparePyEnv
      pyodide = prep.pyodide
      preparePyEnv = prep.preparePyEnv
      sys = prep.sys
      prepareStatus = prep.prepareStatus
    }

    if (prepareStatus && prepareStatus.kind == 'error') {
      return {
        status: 'install-error',
        output: this.takeOutput(sys),
        error: prepareStatus.message,
      }
    } else if (file) {
      try {
        const rawValue = await pyodide.runPythonAsync(file.content, {
          globals: pyodide.toPy({ ...(globals || {}), __name__: '__main__' }),
          filename: file.name,
        })
        return {
          status: 'success',
          output: this.takeOutput(sys),
          returnValueJson: preparePyEnv.dump_json(rawValue, alwaysReturnJson) ?? null,
        }
      } catch (err) {
        return {
          status: 'run-error',
          output: this.takeOutput(sys),
          error: formatError(err),
        }
      }
    } else {
      return {
        status: 'success',
        output: this.takeOutput(sys),
        returnValueJson: null,
      }
    }
  }

  async prepEnv(
    dependencies: string[],
    options?: { offline?: boolean; saveOfflineCache?: boolean },
  ): Promise<PrepResult> {
    const pyodide = await loadPyodide({
      stdout: (msg) => {
        this.logCallback('info', msg)
        this.pushOutput(msg)
      },
      stderr: (msg) => {
        this.logCallback('warning', msg)
        this.pushOutput(msg)
      },
    })

    // see https://github.com/pyodide/pyodide/discussions/5512
    const origLoadPackage = pyodide.loadPackage
    pyodide.loadPackage = (pkgs, opts) =>
      origLoadPackage(pkgs, {
        // stop pyodide printing to stdout/stderr
        messageCallback: (msg: string) => this.logCallback('debug', msg),
        errorCallback: (msg: string) => {
          this.logCallback('error', msg)
          this.pushOutput(`install error: ${msg}`)
        },
        ...opts,
      })

    await pyodide.loadPackage(['micropip', 'pydantic'])
    const sys = pyodide.pyimport('sys')

    const dirPath = '/tmp/mcp_run_python'
    sys.path.append(dirPath)
    const pathlib = pyodide.pyimport('pathlib')
    pathlib.Path(dirPath).mkdir()
    const moduleName = '_prepare_env'

    pathlib.Path(`${dirPath}/${moduleName}.py`).write_text(preparePythonCode)

    const preparePyEnv: PreparePyEnv = pyodide.pyimport(moduleName)

    if (options?.offline) {
      const prepareStatus = await this.restoreOfflineCache(pyodide, preparePyEnv, dependencies)
      return {
        pyodide,
        preparePyEnv,
        sys,
        prepareStatus,
      }
    }

    const basePackages = new Set(Object.keys(pyodide.loadedPackages))
    const beforeSnapshot = options?.saveOfflineCache ? preparePyEnv.snapshot_site_packages() : undefined
    const prepareStatus = await preparePyEnv.prepare_env(pyodide.toPy(dependencies))

    if (options?.saveOfflineCache && prepareStatus.kind === 'success') {
      const builtinPackages = Object.entries(pyodide.loadedPackages)
        .filter(([name, source]) => source === 'default channel' && !basePackages.has(name))
        .map(([name]) => name)
      const manifest: OfflineManifest = { builtinPackages }
      await Deno.writeTextFile(OFFLINE_MANIFEST_PATH, JSON.stringify(manifest))

      if (beforeSnapshot) {
        const zipProxy = preparePyEnv.export_new_site_packages(beforeSnapshot)
        try {
          const zipBytes: Uint8Array = zipProxy.toJs()
          if (zipBytes.byteLength > 0) {
            await Deno.writeFile(OFFLINE_SITE_PACKAGES_PATH, zipBytes)
          }
        } finally {
          zipProxy.destroy?.()
          beforeSnapshot.destroy?.()
        }
      }
    } else if (beforeSnapshot) {
      beforeSnapshot.destroy?.()
    }

    return {
      pyodide,
      preparePyEnv,
      sys,
      prepareStatus,
    }
  }

  private async restoreOfflineCache(
    pyodide: PyodideInterface,
    preparePyEnv: PreparePyEnv,
    dependencies: string[],
  ): Promise<PrepareSuccess | PrepareError> {
    try {
      let manifestLoaded = false
      try {
        const rawManifest = await Deno.readTextFile(OFFLINE_MANIFEST_PATH)
        const manifest = JSON.parse(rawManifest) as OfflineManifest
        manifestLoaded = true
        if (Array.isArray(manifest.builtinPackages) && manifest.builtinPackages.length > 0) {
          await pyodide.loadPackage(manifest.builtinPackages)
        }
      } catch (err) {
        if (!(err instanceof Deno.errors.NotFound)) {
          throw err
        }
      }

      try {
        const zipBytes = await Deno.readFile(OFFLINE_SITE_PACKAGES_PATH)
        if (zipBytes.byteLength > 0) {
          preparePyEnv.restore_site_packages(zipBytes)
        }
      } catch (err) {
        if (!(err instanceof Deno.errors.NotFound)) {
          throw err
        }
      }

      if (!manifestLoaded && dependencies.length > 0) {
        return await preparePyEnv.prepare_env(pyodide.toPy(dependencies))
      }
      // Still apply recursion limit even when no extra packages are needed.
      if (dependencies.length === 0) {
        await preparePyEnv.prepare_env(pyodide.toPy([]))
      }
      return { kind: 'success', dependencies }
    } catch (err) {
      return {
        kind: 'error',
        message: err instanceof Error ? err.message : String(err),
      }
    }
  }

  private takeOutput(sys: any): string[] {
    sys.stdout.flush()
    sys.stderr.flush()
    const { output } = this
    this.output = []
    this.outputBytes = 0
    this.outputTruncated = false
    return output
  }
}

export function asXml(runResult: RunResult): string {
  const xml = [`<status>${runResult.status}</status>`]
  if (runResult.output.length) {
    xml.push('<output>')
    xml.push(...runResult.output.map(escapeWrapperTags))
    xml.push('</output>')
  }
  if (runResult.status == 'success') {
    if (runResult.returnValueJson) {
      xml.push('<return_value>')
      xml.push(escapeWrapperTags(runResult.returnValueJson))
      xml.push('</return_value>')
    }
  } else {
    xml.push('<error>')
    xml.push(escapeWrapperTags(runResult.error))
    xml.push('</error>')
  }
  return xml.join('\n')
}

export function asJson(runResult: RunResult): string {
  const { status, output } = runResult
  const json: Record<string, any> = { status, output }
  if (runResult.status == 'success') {
    json.return_value = JSON.parse(runResult.returnValueJson || 'null')
  } else {
    json.error = runResult.error
  }
  return JSON.stringify(json)
}

// Escape any opening or closing MCP XML wrapper tags (including multiline variants)
// while leaving ordinary Python repr/traceback angle brackets like `<module>` intact.
const WRAPPER_TAG_REGEX = /<\/?\s*(?:status|output|return_value|error)\b[^>]*>?/gis

function escapeWrapperTags(str: string): string {
  return str.replace(WRAPPER_TAG_REGEX, (match) => match.replace(/</g, '&lt;').replace(/>/g, '&gt;'))
}

function formatError(err: any): string {
  let errStr = err.toString()
  errStr = errStr.replace(/^PythonError: +/, '')
  // remove frames from inside pyodide
  errStr = errStr.replace(
    / {2}File "\/lib\/python\d+\.zip\/_pyodide\/.*\n {4}.*\n(?: {4}.*\n)*/g,
    '',
  )
  return errStr
}

interface PrepareSuccess {
  kind: 'success'
  dependencies?: string[]
}
interface PrepareError {
  kind: 'error'
  message: string
}
interface PreparePyEnv {
  prepare_env: (files: CodeFile[]) => Promise<PrepareSuccess | PrepareError>
  dump_json: (value: any, always_return_json: boolean) => string | null | undefined
  snapshot_site_packages: () => any
  export_new_site_packages: (before: any) => any
  restore_site_packages: (zipData: Uint8Array) => void
}
