package binaryintel

import (
	"strconv"
	"strings"
)

// importTable is the closed list of functions that are reported, by category.
// Names are in the form importName gives them.
var importTable = map[string]string{
	"command_execution": `system popen execl execle execlp execv execve execveat execvp execvpe fexecve
		posix_spawn posix_spawnp wordexp wsystem wpopen wexecl wexecv wexecve wexecvp spawnl spawnv spawnve spawnvp
		wspawnl wspawnv wspawnve wspawnvp CreateProcess CreateProcessAsUser CreateProcessWithLogon
		CreateProcessWithToken ShellExecute ShellExecuteEx WinExec NtCreateUserProcess NSTask OBJC_CLASS_$_NSTask
		AuthorizationExecuteWithPrivileges`,
	"unbounded_copy": `gets strcpy strcat stpcpy sprintf vsprintf scanf sscanf fscanf vscanf vsscanf vfscanf wcscpy
		wcscat wcpcpy lstrcpy lstrcat StrCpy StrCat mbscpy mbscat realpath getwd wsprintf wvsprintf swscanf`,
	"format_string": `printf fprintf dprintf vprintf vfprintf vdprintf snprintf vsnprintf asprintf vasprintf syslog
		vsyslog wprintf fwprintf swprintf vwprintf vfwprintf vswprintf snwprintf NSLog err errx warn warnx verr verrx
		vwarn vwarnx FormatMessage`,
	"dynamic_code": `dlopen dlmopen dlsym dlvsym android_dlopen_ext mprotect pkey_mprotect memfd_create mach_vm_protect
		vm_protect LoadLibrary LoadLibraryEx LoadPackagedLibrary LdrLoadDll GetProcAddress LdrGetProcedureAddress
		VirtualAlloc VirtualAlloc2 VirtualProtect NtProtectVirtualMemory NtAllocateVirtualMemory
		FlushInstructionCache pthread_jit_write_protect_np NSCreateObjectFileImageFromMemory CorBindToRuntimeEx`,
	"process_access": `ptrace process_vm_readv process_vm_writev task_for_pid mach_vm_read mach_vm_write OpenProcess
		ReadProcessMemory WriteProcessMemory CreateRemoteThread CreateRemoteThreadEx VirtualAllocEx VirtualProtectEx
		QueueUserAPC SetThreadContext NtUnmapViewOfSection NtWriteVirtualMemory NtReadVirtualMemory
		NtCreateThreadEx SetWindowsHookEx CreateToolhelp32Snapshot MiniDumpWriteDump DebugActiveProcess
		IsDebuggerPresent CheckRemoteDebuggerPresent`,
	"network": `socket connect bind listen accept accept4 send sendto sendmsg recv recvfrom recvmsg getaddrinfo
		gethostbyname WSAStartup WSASocket WSAConnect WSASend WSARecv InternetOpen InternetOpenUrl InternetConnect
		HttpOpenRequest HttpSendRequest WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest
		URLDownloadToFile DnsQuery HttpAddUrl RpcServerListen RpcServerUseProtseqEp CreateNamedPipe
		ConnectNamedPipe curl_easy_init curl_easy_setopt curl_easy_perform CFSocketCreate
		CFStreamCreatePairWithSocketToHost nw_connection_create nw_listener_create pcap_open_live`,
	"tls_verification": `SSL_CTX_set_verify SSL_set_verify SSL_get_verify_result SSL_CTX_set_cert_verify_callback
		SSL_CTX_set_custom_verify X509_verify_cert X509_VERIFY_PARAM_set1_host X509_VERIFY_PARAM_set_flags
		SSL_set1_host SSL_CTX_load_verify_locations SSL_CTX_set_default_verify_paths
		gnutls_certificate_verify_peers2 gnutls_certificate_verify_peers3 gnutls_session_set_verify_cert
		mbedtls_ssl_conf_authmode mbedtls_ssl_conf_verify WinHttpSetOption InternetSetOption
		CertGetCertificateChain CertVerifyCertificateChainPolicy WinVerifyTrust SecTrustEvaluate
		SecTrustEvaluateWithError SecTrustSetExceptions SSLSetSessionOption`,
	"weak_crypto": `MD2 MD2_Init MD4 MD4_Init MD5 MD5_Init MD5_Update MD5_Final EVP_md2 EVP_md4 EVP_md5 SHA1 SHA1_Init
		EVP_sha1 RC4 RC4_set_key EVP_rc4 RC2_set_key EVP_rc2_cbc DES_set_key DES_ecb_encrypt DES_ncbc_encrypt
		EVP_des_ecb EVP_des_cbc EVP_des_ede3_cbc EVP_bf_cbc EVP_aes_128_ecb EVP_aes_192_ecb EVP_aes_256_ecb
		AES_ecb_encrypt CC_MD2 CC_MD4 CC_MD5 CC_MD5_Init CC_SHA1 CC_SHA1_Init mbedtls_md5 mbedtls_sha1
		mbedtls_arc4_crypt mbedtls_des_crypt_ecb crypt MD5Init MD5Final A_SHAInit SystemFunction032 SystemFunction033`,
	"weak_random": `rand srand rand_r random srandom drand48 lrand48 mrand48 srand48 RAND_pseudo_bytes RtlRandom
		RtlRandomEx`,
	"temp_files": `mktemp tmpnam tempnam tmpnam_r wtempnam wtmpnam mkstemp mkdtemp tmpfile GetTempPath GetTempPath2
		GetTempFileName`,
	"privileges": `setuid setgid seteuid setegid setreuid setregid setresuid setresgid setgroups initgroups setfsuid
		capset cap_set_proc prctl unshare setns chroot AdjustTokenPrivileges OpenProcessToken DuplicateTokenEx
		ImpersonateLoggedOnUser ImpersonateNamedPipeClient ImpersonateSelf SetThreadToken RevertToSelf LogonUser
		AuthorizationCreate AuthorizationCopyRights`,
	"file_permissions": `chmod fchmod fchmodat chown fchown lchown fchownat umask setxattr access faccessat
		SetFileSecurity SetNamedSecurityInfo SetSecurityInfo SetKernelObjectSecurity SetSecurityDescriptorDacl
		ConvertStringSecurityDescriptorToSecurityDescriptor`,
	"system_configuration": `OpenSCManager CreateService ChangeServiceConfig ChangeServiceConfig2 StartService
		ControlService DeleteService RegCreateKey RegCreateKeyEx RegSetValue RegSetValueEx RegSetKeyValue
		RegDeleteKey RegDeleteValue RegOpenKeyEx NtLoadDriver DeviceIoControl init_module finit_module
		delete_module mount umount umount2 reboot sethostname sysctl sysctlbyname SMJobBless SMLoginItemSetEnabled
		IOServiceOpen`,
	"deserialization": `PyMarshal_ReadObjectFromString PyMarshal_ReadLastObjectFromFile PyEval_EvalCode
		PyRun_SimpleStringFlags PyRun_StringFlags xmlReadMemory xmlReadFile xmlParseMemory xmlParseFile
		xmlCtxtReadMemory XML_Parse yaml_parser_load OleLoadFromStream CoUnmarshalInterface CoGetObject
		NSUnarchiver OBJC_CLASS_$_NSUnarchiver OBJC_CLASS_$_NSKeyedUnarchiver luaL_loadbufferx luaL_loadstring
		luaL_loadfilex JS_Eval duk_eval_raw`,
}

var importCategory = func() map[string]string {
	m := map[string]string{}
	for category, names := range importTable {
		for name := range strings.FieldsSeq(names) {
			m[name] = category
		}
	}
	return m
}()

// fortifiable are the libc functions _FORTIFY_SOURCE replaces that nearly every
// C program uses.
var fortifiable = func() map[string]bool {
	m := map[string]bool{}
	for name := range strings.FieldsSeq(`memcpy memmove memset mempcpy strcpy strncpy strcat strncat stpcpy stpncpy
		sprintf snprintf vsprintf vsnprintf printf fprintf vprintf vfprintf dprintf vdprintf asprintf vasprintf
		syslog vsyslog gets fgets read pread64 recv recvfrom realpath getcwd wcscpy wcscat wcsncpy wmemcpy`) {
		m[name] = true
	}
	return m
}()

// alwaysChecked are the functions glibc replaces in every call when
// _FORTIFY_SOURCE is 2 or more. The others stay plain where the size of the
// buffer is not known.
var alwaysChecked = strings.Fields(`printf fprintf vprintf vfprintf dprintf vdprintf asprintf vasprintf syslog vsyslog`)

// canaryNames are the symbols code with stack protection refers to.
var canaryNames = []string{"__stack_chk_fail", "__stack_chk_fail_local", "__stack_chk_guard", "__intel_security_cookie"}

// importName gives the plain name of a libc function behind the forms compilers
// and libraries use, and whether it is a length-checked form.
func importName(name string) (plain string, fortified bool) {
	name, _, _ = strings.Cut(name, "@")
	for _, p := range []string{"__isoc99_", "__isoc23_"} {
		if rest, ok := strings.CutPrefix(name, p); ok {
			return rest, false
		}
	}
	if rest, ok := strings.CutSuffix(name, "_chk"); ok && strings.HasPrefix(rest, "__") {
		return strings.TrimLeft(rest, "_"), true
	}
	return name, false
}

// addImport records one imported function. Only names of the closed table are
// kept, so a hostile symbol table cannot fill the memory.
func (im *image) addImport(name string) {
	im.ImportTotal++
	im.noteName(name)
	plain, fortified := importName(name)
	category := importCategory[plain]
	if category == "" && im.pe.is {
		plain = strings.TrimLeft(plain, "_")
		if category = importCategory[plain]; category == "" && plain != "" && strings.ContainsRune("AW", rune(plain[len(plain)-1])) {
			plain = plain[:len(plain)-1]
			category = importCategory[plain]
		}
	}
	if category == "" && im.macho.is {
		plain, _, _ = strings.Cut(plain, "$")
		category = importCategory[plain]
	}
	if category != "" && !(fortified && category == "unbounded_copy") {
		im.group(category, plain)
	}
}

// addOrdinal records a function that is imported by its number. Those of the
// socket libraries mostly are.
func (im *image) addOrdinal(library string, number uint16) {
	im.ImportTotal++
	if library == "ws2_32.dll" || library == "wsock32.dll" {
		im.group("network", library+"#"+strconv.Itoa(int(number)))
	}
}

func (im *image) group(category, name string) {
	if im.groups[category] == nil {
		im.groups[category] = map[string]bool{}
	}
	im.groups[category][name] = true
}

// noteName keeps what the checks and the language hints need of a symbol name.
func (im *image) noteName(name string) {
	plain, fortified := importName(name)
	switch {
	case fortified && !strings.HasPrefix(name, "__stack_chk"):
		if !fortifiable[plain] {
			plain = "other"
		}
		im.names["fortified:"+plain] = true
	case fortifiable[plain]:
		im.names["plain:"+plain] = true
	}
	for _, c := range canaryNames {
		if name == c {
			im.names["canary"] = true
		}
	}
	if im.macho.is && (strings.HasPrefix(name, "objc_release") || strings.HasPrefix(name, "objc_storeStrong") ||
		strings.HasPrefix(name, "objc_retainAutoreleasedReturnValue")) {
		im.names["arc"] = true
	}
	if lang := mangledLanguage(name); lang != "" && im.mangled[lang] == "" {
		im.mangled[lang] = name
	}
}

// rustHash reports whether a name ends as the older names of Rust do: with a
// hash of 16 digits, as in _ZN4core3fmt17h0123456789abcdefE.
func rustHash(name string) bool {
	i := strings.LastIndex(name, "17h")
	return i > 0 && len(name) >= i+20 && name[i+19] == 'E' && strings.Trim(name[i+3:i+19], "0123456789abcdef") == ""
}

// mangledLanguage tells the language from the way a symbol name is encoded.
// Mach-O names arrive without their leading underscore.
func mangledLanguage(name string) string {
	switch {
	case strings.HasPrefix(name, "_R") && len(name) > 4 && strings.ContainsRune("NIMXYC", rune(name[2])):
		return "Rust"
	case strings.HasPrefix(name, "_ZN") && rustHash(name):
		return "Rust"
	case strings.HasPrefix(name, "_Z"), strings.HasPrefix(name, "__Z"):
		return "C++"
	case strings.HasPrefix(name, "?") && strings.Contains(name, "@@"):
		return "C++ (MSVC names)"
	case strings.HasPrefix(name, "$s"), strings.HasPrefix(name, "_$s"), strings.HasPrefix(name, "$S"):
		return "Swift"
	case strings.HasPrefix(name, "OBJC_CLASS_$_"), strings.HasPrefix(name, "_OBJC_CLASS_$_"):
		return "Objective-C"
	}
	return ""
}
