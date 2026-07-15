import { execFile } from 'node:child_process';
import { readFile as fsReadFile, readlink as fsReadlink, stat as fsStat } from 'node:fs/promises';
import { userInfo } from 'node:os';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const commandTimeout = 15_000;
const windowsCommand = [
  '$listeners = Get-NetTCPConnection -State Listen -ErrorAction Stop',
  '$pids = @($listeners | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { [int]$_ })',
  '$filter = ($pids | ForEach-Object { "ProcessId = $_" }) -join " OR "',
  '$processes = @{}',
  'if ($filter) { Get-CimInstance Win32_Process -Filter $filter -ErrorAction Stop | ForEach-Object { $processes[[int]$_.ProcessId] = $_ } }',
  '$currentUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name',
  '$owners = @{}',
  '$candidatePids = @($pids | Where-Object { $p = $processes[[int]$_]; $p -and $p.Name -match "^(?:node|nodejs|python(?:\\d+(?:\\.\\d+)*)?|php|ruby|dotnet|java|mvn|gradle|vite|next|next-server|astro|nuxt|webpack-dev-server|react-scripts|ng|svelte-kit|flask|uvicorn|rails)(?:\\.exe)?$" })',
  '$candidatePids | ForEach-Object { $pidValue = [int]$_; $p = $processes[$pidValue]; if ($p) { try { $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop; $fullOwner = if ($owner.Domain) { [string]::Concat($owner.Domain, [char]92, $owner.User) } else { $owner.User }; $owners[$pidValue] = $fullOwner -ieq $currentUser } catch { $owners[$pidValue] = $null } } }',
  "$listeners | ForEach-Object { $p = $processes[[int]$_.OwningProcess]; [PSCustomObject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; OwningProcess = $_.OwningProcess; ProcessName = $p.Name; CommandLine = $p.CommandLine; CreationDate = if ($p.CreationDate) { $p.CreationDate.ToUniversalTime().ToString('o') } else { $null }; OwnedByCurrentUser = $owners[[int]$_.OwningProcess] } } | ConvertTo-Json -Compress",
].join('; ');

export async function runCommand(command, args, { exec = execFileAsync } = {}) {
  const { stdout } = await exec(command, args, {
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
    windowsHide: true,
    timeout: commandTimeout,
    killSignal: 'SIGTERM',
  });
  return stdout;
}

function splitAddress(value) {
  const match = value.match(/^\[([^\]]+)]:(\d+)$|^(.*):(\d+)$/);
  if (!match) return null;

  return {
    address: match[1] ?? match[3],
    port: Number(match[2] ?? match[4]),
  };
}

export function parseWindowsListeners(output) {
  if (!output.trim()) return [];

  const rows = JSON.parse(output);
  return (Array.isArray(rows) ? rows : [rows]).map((row) => ({
    address: row.LocalAddress,
    port: Number(row.LocalPort),
    pid: Number(row.OwningProcess),
    processName: row.ProcessName ?? null,
    commandLine: row.CommandLine ?? null,
    startedAt: row.CreationDate ?? null,
    ...(typeof row.OwnedByCurrentUser === 'boolean' && {
      ownedByCurrentUser: row.OwnedByCurrentUser,
    }),
  }));
}

export function parseMacListeners(output) {
  const listeners = [];
  let pid = null;
  let processName = null;

  for (const line of output.split(/\r?\n/)) {
    if (line.startsWith('p')) pid = Number(line.slice(1));
    else if (line.startsWith('c')) processName = line.slice(1);
    else if (line.startsWith('n')) {
      const endpoint = splitAddress(line.slice(1));
      if (endpoint) listeners.push({ ...endpoint, pid, processName });
    }
  }

  return listeners;
}

export function parseLinuxListeners(output) {
  return output.split(/\r?\n/).flatMap((line) => {
    const columns = line.trim().split(/\s+/);
    const endpoint = splitAddress(columns[3] ?? '');
    if (!endpoint) return [];

    const process = line.match(/users:\(\(\"([^\"]+)\",pid=(\d+)/);
    return [{
      ...endpoint,
      pid: process ? Number(process[2]) : null,
      processName: process?.[1] ?? null,
    }];
  });
}

function uniqueListeners(listeners, selfPid) {
  const seen = new Set();
  return listeners.filter((listener) => {
    if (listener.pid === selfPid) return false;
    const key = listener.pid == null
      ? `${listener.address}:${listener.port}`
      : `${listener.pid}:${listener.port}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

function commandWarning(command, error) {
  if (error?.killed || error?.code === 'ETIMEDOUT') {
    return `O comando ${command} excedeu ${commandTimeout} ms e foi terminado.`;
  }
  return error?.code === 'ENOENT'
    ? `O comando ${command} não está disponível.`
    : `Não foi possível executar ${command}.`;
}

async function enrichMac(listener, options, warnings) {
  if (listener.pid == null) return listener;
  const values = {};
  for (const [property, column] of [
    ['commandLine', 'command='],
    ['startedAt', 'lstart='],
    ['user', 'user='],
  ]) {
    try {
      values[property] = (await options.run('ps', [
        '-p', String(listener.pid), '-o', column,
      ])).trim() || null;
    } catch {
      warnings.push(`Não foi possível ler todos os dados do PID ${listener.pid} com ps.`);
      break;
    }
  }

  return {
    ...listener,
    commandLine: values.commandLine ?? null,
    startedAt: values.startedAt ?? null,
    ...(values.user != null && options.currentUser != null && {
      ownedByCurrentUser: values.user === options.currentUser,
    }),
  };
}

async function enrichLinux(listener, options, warnings) {
  if (listener.pid == null) return listener;
  const base = `/proc/${listener.pid}`;
  const paths = ['cmdline', 'stat', 'comm', 'status', 'cgroup'];
  const results = await Promise.allSettled([
    ...paths.map((name) => options.readFile(`${base}/${name}`, 'utf8')),
    options.stat(base),
    options.readlink(`${base}/ns/pid`),
    options.readlink('/proc/self/ns/pid'),
  ]);
  if (results.some((result) => result.status === 'rejected')) {
    warnings.push(`Não foi possível ler todos os dados do PID ${listener.pid} em /proc.`);
  }
  const value = (index) => results[index].status === 'fulfilled' ? results[index].value : null;
  const commandLine = value(0)?.split('\0').filter(Boolean).join(' ') || null;
  const processStat = value(1);
  const startedAt = processStat?.slice(processStat.lastIndexOf(') ') + 2).trim().split(/\s+/)[19] ?? null;
  const processName = value(2)?.trim() || listener.processName;
  const statusUid = value(3)?.match(/^Uid:\s+(\d+)/m)?.[1];
  const cgroup = value(4);
  const directory = value(5);
  const pidNamespace = value(6);
  const selfPidNamespace = value(7);
  const knownUid = directory?.uid ?? (statusUid == null ? null : Number(statusUid));
  const completeContainerEvidence = typeof cgroup === 'string'
    && cgroup.trim() !== ''
    && typeof pidNamespace === 'string'
    && pidNamespace.trim() !== ''
    && typeof selfPidNamespace === 'string'
    && selfPidNamespace.trim() !== '';
  const cgroupIsContainer = /(?:^|[\/:._-])(?:docker|containerd|kubepods|podman|libpod|lxc)(?:[\/:._-]|$)/i.test(cgroup ?? '');
  const isContainer = completeContainerEvidence
    ? pidNamespace !== selfPidNamespace || cgroupIsContainer
    : null;

  return {
    ...listener,
    processName,
    commandLine,
    startedAt,
    isContainer,
    ...(knownUid != null && options.currentUid != null && {
      ownedByCurrentUser: knownUid === options.currentUid,
    }),
  };
}

export async function enumerateListeners({
  platform = process.platform,
  selfPid = process.pid,
  currentUid = process.getuid?.(),
  currentUser = userInfo().username,
  run = runCommand,
  readFile = fsReadFile,
  readlink = fsReadlink,
  stat = fsStat,
} = {}) {
  const warnings = [];
  const options = { currentUid, currentUser, run, readFile, readlink, stat };

  try {
    if (platform === 'win32') {
      const output = await run('powershell.exe', [
        '-NoProfile', '-NonInteractive', '-Command', windowsCommand,
      ]);
      return { listeners: uniqueListeners(parseWindowsListeners(output), selfPid), warnings };
    }

    if (platform === 'darwin') {
      const output = await run('lsof', ['-nP', '-iTCP', '-sTCP:LISTEN', '-Fpcn']);
      const listeners = uniqueListeners(parseMacListeners(output), selfPid);
      return {
        listeners: await Promise.all(listeners.map((listener) => enrichMac(listener, options, warnings))),
        warnings,
      };
    }

    if (platform === 'linux') {
      const output = await run('ss', ['-H', '-ltnp']);
      const listeners = uniqueListeners(parseLinuxListeners(output), selfPid);
      return {
        listeners: await Promise.all(listeners.map((listener) => enrichLinux(listener, options, warnings))),
        warnings,
      };
    }

    return { listeners: [], warnings: [`Sistema operativo não suportado: ${platform}.`] };
  } catch (error) {
    const command = platform === 'win32' ? 'powershell.exe' : platform === 'darwin' ? 'lsof' : 'ss';
    return { listeners: [], warnings: [commandWarning(command, error)] };
  }
}
