// KspProbeS08A.cs — QFCore Sprint 02 S-08A: software-KSP non-export proof
// (.NET path, L2 Microsoft Software Key Storage Provider).
//
// What this proves (when run on an isolated Windows machine):
//   1. A persistent ECDSA P-256 machine key can be created in the
//      Microsoft Software KSP with ExportPolicy=None (numeric 0).
//   2. The key can be re-opened by name AFTER the original handle is
//      closed, and signs again (persistence).
//   3. The 72-byte public blob exports; the Rust side converts it to
//      SEC1 and verifies the signature (see
//      crates/qfcore-protocol/tests/s02_ksp_verify.rs).
//   4. The private export is refused, with the HRESULT, the exception
//      type, the message and the export format recorded (the 2026-11-21
//      fourth-round run recorded only the .NET message
//      "不支持请求的操作。" — the HRESULT was NOT recorded; this probe
//      records it, which is the missing datum). An unexpected error code
//      is INCONCLUSIVE, not a pass.
//   5. Service identity + key-file DACL are dumped, so the reviewer can
//      see who may open the key (Broker unauthorized-refusal step is a
//      manual follow-up, see docs/S08A-KSP-PROBE-PLAN.md §3 step 3).
//   6. Probe version, probe-source SHA-256, process identity, token
//      groups, exit code and cleanup result are logged, so a live run
//      can be tied back to exactly this probe source.
//
// Scope (G2 QFCORE-G2-001 §六 Q5): this probe proves L2 only
// (Microsoft Software KSP). A missing TPM does NOT block a full L2
// pass; L1 (TPM hardware protection) is recorded separately as
// OPEN / NOT_TESTED, and an L2 PASS must never be described as
// hardware-grade private-key non-extractability.
//
// Security boundaries:
//   - One test key only, fixed name "qfcore-s08a-test" (overridable with
//     --key-name). Deleted at the end of every run (except an explicit
//     --keep run for the Broker step, which must then be cleaned up by
//     hand); deletion is verified.
//   - Private-key bytes are NEVER printed or written to the log, even if
//     the private export unexpectedly succeeds: only its length and the
//     verdict are recorded, and the buffer is cleared immediately.
//   - The public key, kid, payload, digest and signature ARE printed:
//     they are the Rust-verifiable vectors (public data by design).
//   - No existing keys, certificates, services or configuration are
//     touched. No software is installed. No reboot.
//   - Exit code: 0 = probe ran to completion (a verdict of INCONCLUSIVE
//     or SUPPORTED_EXPORTABLE is data, not a crash); 1 = the probe
//     itself threw an unhandled exception.
//
// Build (on the target Windows machine, pick one):
//   csc.exe: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /nologo /out:KspProbeS08A.exe KspProbeS08A.cs
//   PowerShell Add-Type: see KspProbeS08A.ps1 (fallback when no csc.exe).
//   The source is written in C# 5-compatible syntax on purpose, so both
//   the old csc.exe compiler and PowerShell Add-Type accept it.
//
// Run:
//   KspProbeS08A.exe [log-path] [--key-name NAME] [--device-id ID]
//                    [--nonce-hex HEX32] [--open-only] [--keep]
//                    [--source-sha256 HEX64]
//   Defaults: log-path = .\ksp-s08a.log, key "qfcore-s08a-test",
//   device-id "s08a-probe-device", nonce 16 bytes of 0xAB.
//   --open-only skips create/sign/delete: it only opens the named key
//   and tries to sign (the Broker unauthorized-refusal manual step).
//   --keep leaves the test key behind at the end (only for the Broker
//   step: create with --keep as SYSTEM, then open-only as another
//   identity, then clean up by hand; see the plan §3 step 3).
//   --source-sha256 is filled in by the wrapper (Get-FileHash of this
//   source file); running the exe directly leaves it "not supplied".

using System;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

public static class KspProbeS08A
{
    private const string DefaultKeyName = "qfcore-s08a-test";
    private const string SoftwareProvider = "Microsoft Software Key Storage Provider";
    private const string MachineKeysDir = @"C:\ProgramData\Microsoft\Crypto\Keys";

    // 探针版本：每次改动探针源码须同步 bump；日志首行即记版本与源码 SHA-256
    //（SHA-256 由包装器 KspProbeS08A.ps1 用 Get-FileHash 算出后经
    // --source-sha256 传入；直接运行 exe 时记“未传入”）。
    private const string ProbeVersion = "s03-s08a-1.0";

    // 由包装器或 Add-Type 调用方在 Run 之前写入；exe 路径由 Main 解析
    // --source-sha256 写入。默认“未传入”，不得伪造成已校验。
    public static string SourceSha256 = "(未传入：直接运行 exe，未经包装器传 SHA-256)";

    private const int NTE_NOT_SUPPORTED = unchecked((int)0x80090029);
    private const int NTE_BAD_KEY_STATE = unchecked((int)0x8009000B);
    private const int NTE_NOT_FOUND = unchecked((int)0x80090011);
    private const int NTE_INVALID_PARAMETER = unchecked((int)0x80090027);

    private static StreamWriter _log;

    private static void Log(string line)
    {
        string stamped = string.Format("[{0:yyyy-MM-dd HH:mm:ss}] {1}", DateTime.Now, line);
        Console.WriteLine(stamped);
        if (_log != null)
        {
            _log.WriteLine(stamped);
            _log.Flush();
        }
    }

    private static string Hr(int hr)
    {
        return string.Format("0x{0:X8} ({1})", (uint)hr, Describe(hr));
    }

    private static string Describe(int hr)
    {
        switch (hr)
        {
            case 0: return "SUCCESS";
            case NTE_NOT_SUPPORTED: return "NTE_NOT_SUPPORTED";
            case NTE_BAD_KEY_STATE: return "NTE_BAD_KEY_STATE";
            case NTE_NOT_FOUND: return "NTE_NOT_FOUND";
            case NTE_INVALID_PARAMETER: return "NTE_INVALID_PARAMETER";
            case unchecked((int)0x80070005): return "E_ACCESSDENIED";
            case unchecked((int)0x80090005): return "NTE_BAD_TYPE";
            case unchecked((int)0x80090009): return "NTE_BAD_FLAGS";
            case unchecked((int)0x8009000D): return "NTE_BAD_DATA";
            case unchecked((int)0x80090010): return "NTE_PERM";
            default: return "UNKNOWN";
        }
    }

    private static string Hex(byte[] data)
    {
        StringBuilder sb = new StringBuilder(data.Length * 2);
        foreach (byte b in data)
        {
            sb.AppendFormat("{0:x2}", b);
        }
        return sb.ToString();
    }

    private static bool IsElevated()
    {
        try
        {
            WindowsIdentity id = WindowsIdentity.GetCurrent();
            WindowsPrincipal pr = new WindowsPrincipal(id);
            return pr.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static byte[] ParseHex32(string hex)
    {
        if (hex == null || hex.Length != 32)
        {
            return null;
        }
        byte[] outBytes = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            int hi = Convert.ToInt32(hex.Substring(i * 2, 1), 16);
            int lo = Convert.ToInt32(hex.Substring(i * 2 + 1, 1), 16);
            outBytes[i] = (byte)((hi << 4) | lo);
        }
        return outBytes;
    }

    private static void Lp4(MemoryStream ms, byte[] data)
    {
        byte[] len = BitConverter.GetBytes((uint)data.Length);
        if (BitConverter.IsLittleEndian)
        {
            Array.Reverse(len);
        }
        ms.Write(len, 0, 4);
        ms.Write(data, 0, data.Length);
    }

    // DeviceProofPayloadV1 (ADR-004 §2.8 B.4, frozen):
    // LP4("qfcore.device-proof.v1") || LP4(purpose) || nonce[16] ||
    // LP4(device_id) || U64_BE(generation) || kid[32].
    private static byte[] BuildPayload(string purpose, byte[] nonce16, string deviceId, ulong generation, byte[] kid32)
    {
        using (MemoryStream ms = new MemoryStream())
        {
            Lp4(ms, Encoding.UTF8.GetBytes("qfcore.device-proof.v1"));
            Lp4(ms, Encoding.UTF8.GetBytes(purpose));
            ms.Write(nonce16, 0, 16);
            Lp4(ms, Encoding.UTF8.GetBytes(deviceId));
            byte[] gen = BitConverter.GetBytes(generation);
            if (BitConverter.IsLittleEndian)
            {
                Array.Reverse(gen);
            }
            ms.Write(gen, 0, 8);
            ms.Write(kid32, 0, 32);
            return ms.ToArray();
        }
    }

    // COSE Sig_structure (ADR-004 §2.8 B.4):
    // CBOR(["Signature1", bstr(protected), h'', bstr(payload)]).
    private static byte[] BuildSigStructure(byte[] protectedHeader, byte[] payload)
    {
        using (MemoryStream ms = new MemoryStream())
        {
            ms.WriteByte(0x84); // array(4)
            ms.WriteByte(0x6a); // text(10)
            byte[] context = Encoding.UTF8.GetBytes("Signature1");
            ms.Write(context, 0, context.Length);
            WriteBstr(ms, protectedHeader);
            ms.WriteByte(0x40); // h'' (empty byte string)
            WriteBstr(ms, payload);
            return ms.ToArray();
        }
    }

    private static void WriteBstr(MemoryStream ms, byte[] data)
    {
        if (data.Length < 24)
        {
            ms.WriteByte((byte)(0x40 | data.Length));
        }
        else if (data.Length < 256)
        {
            ms.WriteByte(0x58);
            ms.WriteByte((byte)data.Length);
        }
        else
        {
            ms.WriteByte(0x59);
            byte[] len = BitConverter.GetBytes((ushort)data.Length);
            if (BitConverter.IsLittleEndian)
            {
                Array.Reverse(len);
            }
            ms.Write(len, 0, 2);
        }
        ms.Write(data, 0, data.Length);
    }

    // Protected header (ADR-004 §2.8 B.4): deterministic CBOR {1: -7, 4: kid}.
    private static byte[] BuildProtectedHeader(byte[] kid32)
    {
        byte[] header = new byte[38];
        header[0] = 0xa2;
        header[1] = 0x01;
        header[2] = 0x26; // -7 (ES256)
        header[3] = 0x04;
        header[4] = 0x58;
        header[5] = 0x20;
        Array.Copy(kid32, 0, header, 6, 32);
        return header;
    }

    private static void DumpKeyFileDacl(CngKey key)
    {
        try
        {
            string uniqueName = key.UniqueName;
            Log("密钥容器唯一名 UniqueName=" + uniqueName);
            string path = Path.Combine(MachineKeysDir, uniqueName);
            Log("密钥文件路径=" + path + " 存在=" + File.Exists(path));
            if (!File.Exists(path))
            {
                Log("密钥文件未找到，DACL 无法读取（不阻塞后续步骤）。");
                return;
            }
            FileSecurity acl = File.GetAccessControl(path);
            IdentityReference owner = acl.GetOwner(typeof(SecurityIdentifier));
            Log("密钥文件 Owner=" + ((owner == null) ? "(未知)" : owner.Value));
            AuthorizationRuleCollection rules = acl.GetAccessRules(true, true, typeof(SecurityIdentifier));
            Log("密钥文件 DACL 规则数=" + rules.Count);
            foreach (FileSystemAccessRule rule in rules)
            {
                Log(string.Format("  DACL {0} {1} {2}",
                    rule.IdentityReference.Value, rule.FileSystemRights, rule.AccessControlType));
            }
        }
        catch (Exception ex)
        {
            Log("DACL 读取失败（不阻塞后续步骤）: " + ex.GetType().FullName + ": " + ex.Message);
        }
    }

    private static void DumpIdentity()
    {
        try
        {
            WindowsIdentity id = WindowsIdentity.GetCurrent();
            Log("当前身份 Name=" + id.Name + " SID=" + id.User.Value + " IsSystem=" + (id.User.Value == "S-1-5-18"));
            Log("管理员权限=" + IsElevated() + " 身份验证类型=" + id.AuthenticationType);
        }
        catch (Exception ex)
        {
            Log("身份读取失败: " + ex.GetType().FullName + ": " + ex.Message);
        }
        Log("OS=" + Environment.OSVersion.VersionString + " 64位系统=" + Environment.Is64BitOperatingSystem + " 64位进程=" + Environment.Is64BitProcess);
        Log(".NET CLR=" + Environment.Version.ToString() + " 机器=" + Environment.MachineName + " 用户=" + Environment.UserName);
        try
        {
            Process proc = Process.GetCurrentProcess();
            Log("进程 PID=" + proc.Id + " 进程名=" + proc.ProcessName);
        }
        catch (Exception ex)
        {
            Log("进程信息读取失败: " + ex.GetType().FullName + ": " + ex.Message);
        }
        try
        {
            WindowsIdentity id2 = WindowsIdentity.GetCurrent();
            IdentityReferenceCollection groups = id2.Groups;
            if (groups == null)
            {
                Log("访问令牌组=（空）");
            }
            else
            {
                Log("访问令牌组数=" + groups.Count);
                foreach (IdentityReference g in groups)
                {
                    Log("  令牌组 SID=" + g.Value);
                }
            }
        }
        catch (Exception ex)
        {
            Log("访问令牌组读取失败: " + ex.GetType().FullName + ": " + ex.Message);
        }
        // TPM 状态只作环境记录，不作 L2 门禁（G2 QFCORE-G2-001 §六 Q5）：
        // 无 TPM 不妨碍 L2 完整通过；L1 另记 OPEN／NOT_TESTED。
        // 本探针不直接查 TPM；TpmPresent/TpmReady 由执行者按检查清单
        // 步骤 0 用 Get-Tpm 记入执行记录。
        Log("TPM 状态见执行检查清单步骤 0（Get-Tpm 另行记录，不由本探针判定；无 TPM 不影响 L2 判定）。");
    }

    public static void Main(string[] args)
    {
        string logPath = Path.Combine(Directory.GetCurrentDirectory(), "ksp-s08a.log");
        string keyName = DefaultKeyName;
        string deviceId = "s08a-probe-device";
        byte[] nonce16 = new byte[16];
        for (int i = 0; i < 16; i++)
        {
            nonce16[i] = 0xAB;
        }
        bool openOnly = false;
        bool keepKey = false;
        if (args != null)
        {
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--key-name" && i + 1 < args.Length)
                {
                    keyName = args[++i];
                }
                else if (args[i] == "--device-id" && i + 1 < args.Length)
                {
                    deviceId = args[++i];
                }
                else if (args[i] == "--nonce-hex" && i + 1 < args.Length)
                {
                    byte[] parsed = ParseHex32(args[++i]);
                    if (parsed != null)
                    {
                        nonce16 = parsed;
                    }
                    else
                    {
                        Console.WriteLine("nonce 须为 32 个十六进制字符（16 字节），已忽略，沿用默认。");
                    }
                }
                else if (args[i] == "--open-only")
                {
                    openOnly = true;
                }
                else if (args[i] == "--keep")
                {
                    keepKey = true;
                }
                else if (args[i] == "--source-sha256" && i + 1 < args.Length)
                {
                    SourceSha256 = args[++i];
                }
                else if (!args[i].StartsWith("--"))
                {
                    logPath = args[i];
                }
            }
        }
        Run(logPath, keyName, deviceId, nonce16, openOnly, keepKey);
    }

    // Add-Type 路线入口：[KspProbeS08A]::Run("C:\qfcore-ksp-test\ksp-s08a.log", "qfcore-s08a-test", "s08a-probe-device", $nonce16, $false, $false)
    // 旧的 5 参数调用仍可用（见下方重载，keepKey 默认为 false）。
    // keepKey=true 时跑完不删除测试密钥，仅供 Broker 越权步骤留钥匙用；
    // 用完必须手工清理（见检查清单 §3 步骤 3），否则 live 记录不完整。
    public static void Run(string logPath, string keyName, string deviceId, byte[] nonce16, bool openOnly)
    {
        Run(logPath, keyName, deviceId, nonce16, openOnly, false);
    }

    public static void Run(string logPath, string keyName, string deviceId, byte[] nonce16, bool openOnly, bool keepKey)
    {
        int exitCode = 0;
        try
        {
            _log = new StreamWriter(logPath, false, new UTF8Encoding(false));
            Log("=== QFCore Sprint 02 S-08A：软件 KSP 非导出证明探针（.NET 路径） ===");
            Log("时间(本地)=" + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " 时间(UTC)=" + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"));
            Log("探针版本=" + ProbeVersion + " 源码 SHA-256=" + SourceSha256);
            Log("KSP=" + SoftwareProvider + "（L2 软件 KSP；L1 TPM 硬件保护不在本探针范围，另记 OPEN／NOT_TESTED）");
            Log("测试密钥名=" + keyName + " 设备ID=" + deviceId + " 模式=" + (openOnly ? "open-only（只打开不建钥）" : "full（建钥/签名/导出/删除）") + " 保留密钥=" + (keepKey ? "是（--keep，仅供 Broker 步骤）" : "否"));
            DumpIdentity();
            Log("");

            CngProvider provider = new CngProvider(SoftwareProvider);
            if (openOnly)
            {
                RunOpenOnly(provider, keyName, deviceId, nonce16);
            }
            else
            {
                RunFull(provider, keyName, deviceId, nonce16, keepKey);
            }
            Log("=== 探针流程结束 ===");
        }
        catch (Exception ex)
        {
            try
            {
                CryptographicException cex = ex as CryptographicException;
                if (cex != null)
                {
                    Log("程序自身异常: " + ex.GetType().FullName + ": " + ex.Message + " HRESULT=" + Hr(cex.HResult));
                }
                else
                {
                    Log("程序自身异常: " + ex.GetType().FullName + ": " + ex.Message);
                }
            }
            catch { }
            try { Console.WriteLine("程序自身异常: " + ex); } catch { }
            exitCode = 1;
        }
        finally
        {
            try { Log("退出码=" + exitCode + "（0=探针跑完，1=探针自身异常）。"); } catch { }
            if (_log != null)
            {
                try { _log.Flush(); _log.Close(); } catch { }
                _log = null;
            }
        }
        Environment.ExitCode = exitCode;
    }

    private static void CleanupLeftover(CngProvider provider, string keyName)
    {
        try
        {
            CngKey existing = CngKey.Open(keyName, provider, CngKeyOpenOptions.MachineKey);
            Log("发现残留同名测试密钥，先删除。");
            existing.Delete();
            Log("残留密钥删除成功。");
        }
        catch (CryptographicException ex)
        {
            Log(string.Format("残留检查：无同名机器密钥，CngKey.Open={0}（预期）。", Hr(ex.HResult)));
        }
    }

    private static void RunFull(CngProvider provider, string keyName, string deviceId, byte[] nonce16, bool keepKey)
    {
        CleanupLeftover(provider, keyName);

        // 1) 建持久机器密钥：ECDSA P-256，Signing 用途，ExportPolicy=None。
        CngKeyCreationParameters creation = new CngKeyCreationParameters();
        creation.Provider = provider;
        creation.KeyUsage = CngKeyUsages.Signing;
        creation.KeyCreationOptions = CngKeyCreationOptions.MachineKey;
        creation.ExportPolicy = CngExportPolicies.None;
        CngKey key = CngKey.Create(CngAlgorithm.ECDsaP256, keyName, creation);
        Log("CngKey.Create(ECDsaP256, machine, ExportPolicy=None) => SUCCESS");
        Log("建钥参数：算法=ECDsaP256 用途=Signing 机器密钥=True ExportPolicy=None（数值 0） KSP=" + SoftwareProvider);
        Log("密钥已持久化：IsMachineKey=" + key.IsMachineKey + " IsEphemeral=" + key.IsEphemeral);

        bool signOk = false;
        bool verifyOk = false;
        bool privExportRefused = false;
        bool privExportSucceeded = false;
        int privExportHr = 0;
        bool pubExportOk = false;
        int pubBlobLen = -1;
        bool cleanupOk = false;
        bool cleanupDeferred = keepKey;
        CngKey reopened = null;
        try
        {
            DumpKeyFileDacl(key);

            // 2) 公钥导出：预期 72 字节 ECCPublicBlob；分别记录公钥行为。
            byte[] pubBlob = key.Export(CngKeyBlobFormat.EccPublicBlob);
            pubBlobLen = pubBlob.Length;
            pubExportOk = (pubBlobLen == 72);
            Log(string.Format("公钥导出 EccPublicBlob => SUCCESS，长度={0} 字节（预期 72）。", pubBlobLen));
            if (pubBlobLen != 72)
            {
                Log("公钥导出长度不是 72，判定为 INCONCLUSIVE（须人工复核）。");
            }
            byte[] sec1 = new byte[65];
            sec1[0] = 0x04;
            Array.Copy(pubBlob, 8, sec1, 1, 64);
            byte[] kid;
            using (SHA256 sha = SHA256.Create())
            {
                kid = sha.ComputeHash(sec1);
            }
            Log("SEC1_HEX=" + Hex(sec1));
            Log("KID_HEX=" + Hex(kid));

            // 3) 签名：按 ADR-004 组 payload → 保护头 → Sig_structure →
            //    SHA-256 摘要 → ECDsaCng.SignHash（64 字节 r‖s）。
            byte[] payload = BuildPayload("connection", nonce16, deviceId, 1, kid);
            byte[] protectedHeader = BuildProtectedHeader(kid);
            byte[] sigStructure = BuildSigStructure(protectedHeader, payload);
            byte[] digest;
            using (SHA256 sha = SHA256.Create())
            {
                digest = sha.ComputeHash(sigStructure);
            }
            Log("PAYLOAD_HEX=" + Hex(payload));
            Log("PROTECTED_HEX=" + Hex(protectedHeader));
            Log("DIGEST_HEX=" + Hex(digest));
            byte[] signature;
            using (ECDsaCng ecdsa = new ECDsaCng(key))
            {
                ecdsa.HashAlgorithm = CngAlgorithm.Sha256;
                signature = ecdsa.SignHash(digest);
                signOk = true;
                Log(string.Format("签名 SignHash => SUCCESS，签名长度={0} 字节（预期 64）。", signature.Length));
                Log("SIGNATURE_HEX=" + Hex(signature));
                verifyOk = ecdsa.VerifyHash(digest, signature);
                Log("本地验签 VerifyHash => " + (verifyOk ? "SUCCESS" : "FAIL"));
            }

            // 4) 私钥导出：预期被拒；私钥行为与公钥行为分别记录。
            //    绝不把私钥字节写进日志。记录 HRESULT、异常类型、消息
            //    与导出格式（EccPrivateBlob）；意外错误码不是“拒绝成功”，
            //    须判 INCONCLUSIVE 并人工复核。
            try
            {
                byte[] privBlob = key.Export(CngKeyBlobFormat.EccPrivateBlob);
                privExportSucceeded = true;
                Log(string.Format("私钥导出 EccPrivateBlob => UNEXPECTED SUCCESS，长度={0} 字节（密钥内容不记日志）。", privBlob.Length));
                Array.Clear(privBlob, 0, privBlob.Length);
                privExportRefused = false;
            }
            catch (CryptographicException ex)
            {
                privExportHr = ex.HResult;
                privExportRefused = (privExportHr == NTE_NOT_SUPPORTED || privExportHr == NTE_BAD_KEY_STATE);
                Log(string.Format("私钥导出 EccPrivateBlob => 拒绝，异常类型={0}，HRESULT={1}，消息=\"{2}\"。", ex.GetType().FullName, Hr(privExportHr), ex.Message));
            }
            catch (Exception ex)
            {
                // 非 CryptographicException 没有可记的 HRESULT：只记类型
                // 与消息，判 INCONCLUSIVE（不得把“导出抛了别的异常”
                // 当成拒绝成功）。
                privExportRefused = false;
                Log(string.Format("私钥导出 EccPrivateBlob => 异常（非 CryptographicException，无 HRESULT 可记），异常类型={0}，消息=\"{1}\"。", ex.GetType().FullName, ex.Message));
            }

            // 5) 持久性（G2 Q5：关句柄后按名重开再签名）：先 Dispose 原
            //    CngKey 句柄（只关句柄，不删持久密钥），再按名重开并再
            //    次签名。原句柄还开着就重开，证明的只是“多句柄”，不是
            //    密钥持久存在。
            key.Dispose();
            key = null;
            reopened = CngKey.Open(keyName, provider, CngKeyOpenOptions.MachineKey);
            Log("CngKey.Open(重开，原句柄已关) => SUCCESS");
            byte[] signature2;
            using (ECDsaCng ecdsa2 = new ECDsaCng(reopened))
            {
                ecdsa2.HashAlgorithm = CngAlgorithm.Sha256;
                signature2 = ecdsa2.SignHash(digest);
                Log(string.Format("重开后签名 => SUCCESS，签名长度={0} 字节。", signature2.Length));
                bool verify2 = ecdsa2.VerifyHash(digest, signature2);
                Log("重开后本地验签 => " + (verify2 ? "SUCCESS" : "FAIL"));
                signOk = signOk && verify2;
            }
        }
        finally
        {
            // 6) 必删：无论前面成败，测试密钥必须删除；删完验证打不开。
            //    --keep 时跳过删除与残留清理（仅供 Broker 越权步骤留钥匙；
            //    用完必须按检查清单手工清理并补记清理结果）。
            //    删除走重开后的句柄（原句柄在步骤 5 已关）；若重开前即
            //    出错，原句柄仍在 key 里，删它。
            if (keepKey)
            {
                Log("已按 --keep 保留测试密钥（不删除、不做残留清理），供 Broker 越权步骤使用；用完必须手工清理并补记清理结果。");
            }
            else
            {
                CngKey toDelete = reopened ?? key;
                bool deleteOk = false;
                if (toDelete == null)
                {
                    Log("删除跳过：建钥前即失败，无密钥句柄（见上方异常）。");
                }
                else
                {
                    try
                    {
                        toDelete.Delete();
                        Log("CngKey.Delete(" + keyName + ") => SUCCESS");
                        deleteOk = true;
                    }
                    catch (Exception ex)
                    {
                        Log("删除失败，残留须按手册手工清理: " + ex.GetType().FullName + ": " + ex.Message);
                    }
                }
                try
                {
                    CngKey gone = CngKey.Open(keyName, provider, CngKeyOpenOptions.MachineKey);
                    Log("删除验证：密钥居然还能打开，清理失败，须人工处理。");
                    cleanupOk = false;
                    gone.Dispose();
                }
                catch (CryptographicException ex)
                {
                    Log(string.Format("删除验证：重开已被拒，{0}（预期，密钥已清除）。", Hr(ex.HResult)));
                    cleanupOk = deleteOk;
                }
                CleanupLeftover(provider, keyName);
            }
        }

        // ---- 判定（L2 软件 KSP 范围） ----
        Log("");
        Log("=== 汇总判定（L2 软件 KSP 范围） ===");
        Log(string.Format("公钥导出={0}（长度 {1}，预期 72）", pubExportOk ? "OK" : "FAIL", pubBlobLen));
        Log(string.Format("签名+本地验签={0}", (signOk && verifyOk) ? "OK" : "FAIL"));
        Log(string.Format("私钥导出被拒={0}（HRESULT={1}）", privExportRefused ? "YES" : "NO", Hr(privExportHr)));
        Log(string.Format("清理={0}", cleanupDeferred ? "已延期（--keep，须手工清理后补记）" : (cleanupOk ? "OK（已删除且重开被拒）" : "FAIL（见上方删除／删除验证记录）")));
        string verdict;
        string reason;
        if (signOk && verifyOk && pubExportOk && privExportRefused && (cleanupOk || cleanupDeferred))
        {
            verdict = "SUPPORTED_NONEXPORTABLE";
            reason = "可建持久机器密钥、可重开、可签名验签、公钥导出 72 字节、私钥导出被拒。";
        }
        else if (privExportSucceeded)
        {
            verdict = "SUPPORTED_EXPORTABLE";
            reason = "密钥可用但私钥能导出，不符合设备身份非导出要求。";
        }
        else
        {
            verdict = "INCONCLUSIVE";
            reason = "有一项以上未达预期（或清理失败、或私钥导出报了意外错误码），须人工复核逐项 HRESULT。";
        }
        Log("判定: " + verdict + " | " + reason);
        Log("范围说明：本判定只覆盖 L2（Microsoft Software KSP）。无 TPM 不妨碍 L2 完整通过；L1（TPM 硬件保护）另记 OPEN／NOT_TESTED；绝不把 L2 PASS 描述为硬件级私钥不可提取（G2 QFCORE-G2-001 §六 Q5）。live 证据须经 Rust 验签复核后才算证明。");
    }

    private static void RunOpenOnly(CngProvider provider, string keyName, string deviceId, byte[] nonce16)
    {
        // Broker 越权拒绝手动步骤用：以另一身份（非 SYSTEM／非管理员）运行，
        // 只打开已存在的密钥并尝试签名；预期打开或签名被拒并记录 HRESULT。
        Log("open-only 模式：只打开密钥，不建钥、不删除。");
        DumpIdentity();
        try
        {
            CngKey key = CngKey.Open(keyName, provider, CngKeyOpenOptions.MachineKey);
            Log("CngKey.Open => SUCCESS（该身份能打开密钥，越权拒绝未发生）。");
            DumpKeyFileDacl(key);
            byte[] pubBlob = key.Export(CngKeyBlobFormat.EccPublicBlob);
            Log(string.Format("公钥导出 => SUCCESS，长度={0} 字节。", pubBlob.Length));
            byte[] sec1 = new byte[65];
            sec1[0] = 0x04;
            Array.Copy(pubBlob, 8, sec1, 1, 64);
            byte[] kid;
            using (SHA256 sha = SHA256.Create())
            {
                kid = sha.ComputeHash(sec1);
            }
            byte[] payload = BuildPayload("connection", nonce16, deviceId, 1, kid);
            byte[] protectedHeader = BuildProtectedHeader(kid);
            byte[] sigStructure = BuildSigStructure(protectedHeader, payload);
            byte[] digest;
            using (SHA256 sha = SHA256.Create())
            {
                digest = sha.ComputeHash(sigStructure);
            }
            using (ECDsaCng ecdsa = new ECDsaCng(key))
            {
                ecdsa.HashAlgorithm = CngAlgorithm.Sha256;
                byte[] signature = ecdsa.SignHash(digest);
                Log(string.Format("签名 => SUCCESS，签名长度={0} 字节。判定：该身份未被拒绝，记下来复核 DACL。", signature.Length));
                Log("SIGNATURE_HEX=" + Hex(signature));
            }
        }
        catch (CryptographicException ex)
        {
            Log(string.Format("CngKey.Open/签名 => 拒绝，异常类型={0}，HRESULT={1}，消息=\"{2}\"。判定：越权拒绝已发生（预期结果之一），记下来复核。", ex.GetType().FullName, Hr(ex.HResult), ex.Message));
        }
        catch (Exception ex)
        {
            Log(string.Format("CngKey.Open/签名 => 异常（非 CryptographicException，无 HRESULT 可记），异常类型={0}，消息=\"{1}\"。判定：INCONCLUSIVE，记下来复核。", ex.GetType().FullName, ex.Message));
        }
        Log("open-only 结束（密钥未删除，仍在原地）。");
    }
}
