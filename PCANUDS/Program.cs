#pragma warning disable 0618
// =====================================================================
// 任意 UDS 请求交互发送示例：控制台逐条输入十六进制报文（如 10 03、22 F1 90）
// 消息类型为 USDT，ISO-TP 的 PCI、流控帧与超时均由 PCAN-UDS 内部处理
// =====================================================================

using System;
using System.Text;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;

using Peak.Can.Uds;
using Peak.Can.IsoTp;
using Peak.Can.Basic;

using PCANUDS.Flash;

namespace PCANUDS
{
    internal class Program
    {
        private static readonly cantp_handle CHANNEL = cantp_handle.PCANTP_HANDLE_USBBUS1;
        /// <summary>物理请求的发送 CAN ID。</summary>
        private const uint TX_ID = 0x732;
        private const uint RX_ID = 0x7B2;
        private const ushort TESTER_ADDR = 0xF1;
        private const ushort ECU_ADDR = 0x10;

        /// <summary>功能寻址 CAN ID（广播请求，总线上所有 ECU 都应接收）。</summary>
        private const uint FUNC_ID = 0x7DF;

        /// <summary>功能寻址时 ECU 侧的目标地址（标准 OBD 功能地址）。</summary>
        private const ushort FUNC_TARGET_ADDR = 0x33;

        static void Main(string[] args)
        {
            Console.WriteLine("=== PCAN-UDS CAN FD [任意 UDS 请求发送] ===");

            string bitrateFd = "f_clock=80000000,nom_brp=2,nom_tseg1=63,nom_tseg2=16,nom_sjw=16,data_brp=2,data_tseg1=15,data_tseg2=4,data_sjw=4";

            uds_status status = UDSApi.InitializeFD_2013(CHANNEL, bitrateFd);
            if (status == uds_status.PUDS_STATUS_ALREADY_INITIALIZED)
            {
                UDSApi.Uninitialize_2013(CHANNEL);
                status = UDSApi.InitializeFD_2013(CHANNEL, bitrateFd);
            }

            if (!UDSApi.StatusIsOk_2013(status))
            {
                Console.WriteLine($"❌ 初始化失败: 0x{(uint)status:X8}");
                return;
            }
            Console.WriteLine("✅ CAN FD 通道初始化成功。");

            // 与成功抓包 C:\ok.trc 对齐：发送帧用 0x00 填充
            SetCanPaddingValue(0x00);

            try
            {
                if (!SetupMappings())
                {
                    Console.WriteLine("❌ CAN 映射建立失败，流程终止。请检查 PCAN 通道是否被其它程序占用。");
                    return;
                }

                // 带 flash 子命令时走驱动刷写，带 flashapp 时刷应用区；均返回后由 finally 释放通道
                if (args.Length > 0 && string.Equals(args[0], "flash", StringComparison.OrdinalIgnoreCase))
                {
                    RunFlashCommand(args);
                    return;
                }

                if (args.Length > 0 && string.Equals(args[0], "flashapp", StringComparison.OrdinalIgnoreCase))
                {
                    RunFlashAppCommand(args);
                    return;
                }

                // 交互循环：每输入一条就发一条，便于连续调试不同服务；单条失败不中断后续输入
                while (true)
                {
                    Console.WriteLine();
                    Console.Write("请输入 UDS 请求（十六进制，空格分隔，如 10 03）；输入 exit 退出：");
                    string input = Console.ReadLine();

                    if (string.IsNullOrWhiteSpace(input)) continue;
                    if (string.Equals(input.Trim(), "exit", StringComparison.OrdinalIgnoreCase)) break;

                    byte[] udsData;
                    string reason;
                    if (!TryParseHexBytes(input, out udsData, out reason))
                    {
                        Console.WriteLine($"⚠️ 输入无效：{reason}");
                        continue;
                    }

                    SendUdsRequest(udsData);
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"❌ 发生未捕获异常: {ex.Message}");
            }
            finally
            {
                UDSApi.Uninitialize_2013(CHANNEL);
                Console.WriteLine("通道已释放。");
            }

            Console.ReadKey();
        }

        /// <summary>
        /// 执行 flash 子命令：解析 Intel HEX 文件并按 UDS 流程刷写。
        /// </summary>
        /// <param name="args">命令行参数，<c>args[1]</c> 为 hex 文件路径。</param>
        private static void RunFlashCommand(string[] args)
        {
            if (args.Length < 2 || string.IsNullOrWhiteSpace(args[1]))
            {
                Console.WriteLine("用法：PCANUDS.exe flash <固件.hex>");
                return;
            }

            // 统计整个刷写流程耗时（含 hex 解析、会话建立、下载与校验）
            Stopwatch totalTimer = Stopwatch.StartNew();

            // 刷写文件期间每帧固定 8 字节
            SetCanFdTxDlc(8);

            byte[] image;
            try
            {
                image = HexFileParser.Parse(args[1]);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"❌ 解析 hex 文件失败：{ex.Message}");
                return;
            }

            // 解析阶段的告警（地址空洞、未知记录等）在这里一次性输出
            foreach (string warning in HexFileParser.LastWarnings)
            {
                Console.WriteLine($"⚠️ {warning}");
            }

            Console.WriteLine($"镜像信息：起始地址 0x{HexFileParser.BaseAddress:X8}，长度 {image.Length} 字节");

            // 安全算法依赖供应商 DLL，先确认文件存在，避免刷到一半才发现算法不可用
            const string SecurityDllPath = @"C:\SourceCode\Data\GAC_LCM_HASCOVISION_SA.dll";
            if (!File.Exists(SecurityDllPath))
            {
                Console.WriteLine("❌ 未找到安全算法 DLL：" + SecurityDllPath);
                Console.WriteLine("   请确认路径正确，或修改 SecurityDll 中的 DllPath 常量后重新编译。");
                return;
            }

            // 接入供应商 DLL：签名 Func<byte[], byte[]>，内部调用 GenerateKeyEx
            UdsFlasher.SeedToKey = seed => SecurityDll.ComputeKey(seed, FlashConfig.SecurityAccessLevel);

            UdsFlasher flasher = new UdsFlasher(CHANNEL, BuildRequestConfig(), Console.WriteLine);
            bool success = flasher.RunFlashDriver(image, HexFileParser.BaseAddress);

            totalTimer.Stop();
            SetCanFdTxDlc(0);
            Console.WriteLine(success ? "✅ 刷写成功。" : "❌ 刷写失败，请根据上方日志定位。");
            Console.WriteLine($"⏱️ 总耗时：{totalTimer.Elapsed.TotalSeconds:F2} 秒");
        }

        /// <summary>
        /// 执行 flashapp 子命令：先加载 FlashDriver，再依次刷写一个或多个应用镜像。
        /// </summary>
        /// <param name="args">命令行参数，<c>args[1..]</c> 为应用 hex 文件路径。</param>
        private static void RunFlashAppCommand(string[] args)
        {
            if (args.Length < 2)
            {
                Console.WriteLine("用法：PCANUDS.exe flashapp <应用.hex> [应用2.hex ...]");
                return;
            }

            const string DriverPath = @"C:\SourceCode\Data\T68_FlashDriver_V01.hex";

            byte[] driver;
            try
            {
                driver = HexFileParser.Parse(DriverPath);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"❌ 解析驱动 hex 失败：{ex.Message}");
                return;
            }

            uint driverAddress = HexFileParser.BaseAddress;
            Console.WriteLine($"驱动：{Path.GetFileName(DriverPath)}，地址 0x{driverAddress:X8}，{driver.Length} 字节");

            // 安全算法依赖供应商 DLL，先确认存在，避免刷到一半才发现不可用
            const string SecurityDllPath = @"C:\SourceCode\Data\GAC_LCM_HASCOVISION_SA.dll";
            if (!File.Exists(SecurityDllPath))
            {
                Console.WriteLine("❌ 未找到安全算法 DLL：" + SecurityDllPath);
                return;
            }
            UdsFlasher.SeedToKey = seed => SecurityDll.ComputeKey(seed, FlashConfig.SecurityAccessLevel);

            UdsFlasher flasher = new UdsFlasher(CHANNEL, BuildRequestConfig(), Console.WriteLine);

            int total = args.Length - 1;
            int successCount = 0;
            int failedIndex = -1;

            // 统计整个 flashapp 流程耗时（含驱动解析与所有文件）
            Stopwatch totalTimer = Stopwatch.StartNew();

            // 刷写文件期间每帧固定 8 字节
            SetCanFdTxDlc(8);

            for (int i = 1; i < args.Length; i++)
            {
                string path = args[i];
                Console.WriteLine();
                Console.WriteLine($"=== [{i}/{total}] {Path.GetFileName(path)} ===");

                // 单个文件的耗时（解析 + 加载驱动 + 擦除 + 下载 + 校验）
                Stopwatch fileTimer = Stopwatch.StartNew();

                byte[] app;
                try
                {
                    app = HexFileParser.Parse(path);
                }
                catch (Exception ex)
                {
                    fileTimer.Stop();
                    Console.WriteLine($"❌ 解析 {path} 失败：{ex.Message}，耗时 {fileTimer.Elapsed.TotalSeconds:F2} 秒");
                    failedIndex = i;
                    break;
                }

                uint appAddress = HexFileParser.BaseAddress;
                foreach (string warning in HexFileParser.LastWarnings)
                {
                    Console.WriteLine($"⚠️ {warning}");
                }
                Console.WriteLine($"应用：地址 0x{appAddress:X8}，{app.Length} 字节");

                // 只有第一个文件需要建立会话；每个文件刷前都重新加载驱动（与 C:\ok.trc 一致）
                if (flasher.FlashApplication(driver, driverAddress, app, appAddress, i == 1, true))
                {
                    fileTimer.Stop();
                    Console.WriteLine($"✅ {Path.GetFileName(path)} 刷写成功，耗时 {fileTimer.Elapsed.TotalSeconds:F2} 秒");
                    successCount++;
                }
                else
                {
                    fileTimer.Stop();
                    Console.WriteLine($"❌ {Path.GetFileName(path)} 刷写失败，耗时 {fileTimer.Elapsed.TotalSeconds:F2} 秒，已中止后续文件刷写");
                    failedIndex = i;
                    break;
                }
            }

            totalTimer.Stop();
            SetCanFdTxDlc(0);

            // 全部文件刷写成功后的收尾：完成例程 → 保活 → ECU 复位（与成功抓包 C:\ok.trc 一致）
            if (failedIndex < 0 && successCount == total)
            {
                Console.WriteLine();
                Console.WriteLine("--- 刷写收尾 ---");
                flasher.FinishFlashing();
            }

            Console.WriteLine();
            if (failedIndex >= 0)
            {
                Console.WriteLine($"❌ 在第 {failedIndex}/{total} 个文件处中止，已完成 {successCount} 个，剩余 {total - failedIndex} 个未刷写");
            }
            else
            {
                Console.WriteLine($"完成：{successCount}/{total} 个文件成功");
            }
            Console.WriteLine($"⏱️ 总耗时：{totalTimer.Elapsed.TotalSeconds:F2} 秒");
        }

        /// <summary>
        /// 构造 UDS 请求的消息配置。
        /// </summary>
        /// <returns>用于发送物理寻址 USDT 请求的消息配置。</returns>
        static uds_msgconfig BuildRequestConfig()
        {
            uds_msgconfig config = new uds_msgconfig();
            config.can_id = TX_ID;
            // 成功抓包 C:\ok.trc 中我方发送帧为 FD（不带 BRS），故此处不加 BRS 标志
            config.can_msgtype = cantp_can_msgtype.PCANTP_CAN_MSGTYPE_STANDARD |
                                 cantp_can_msgtype.PCANTP_CAN_MSGTYPE_FD;
            config.type = uds_msgtype.PUDS_MSGTYPE_USDT;
            config.nai = new uds_netaddrinfo
            {
                protocol = uds_msgprotocol.PUDS_MSGPROTOCOL_ISO_15765_2_11B_NORMAL,
                target_type = cantp_isotp_addressing.PCANTP_ISOTP_ADDRESSING_PHYSICAL,
                source_addr = TESTER_ADDR,
                target_addr = ECU_ADDR,
                extension_addr = 0
            };
            return config;
        }

        /// <summary>
        /// 设置发送方向使用的 CAN FD DLC 上限。该参数为全局设置，作用期内所有发送帧都被填充到该 DLC 对应的长度。
        /// </summary>
        /// <param name="dlc">DLC 值：8 表示每帧 8 字节；15 表示每帧 64 字节；0 表示恢复按数据长度自动选择。</param>
        /// <returns>参数设置成功返回 true。</returns>
        /// <remarks>
        /// 该参数是全局的，无法只作用于 36 数据帧：刷写流程中的 3E 00、10 03、31 01 02 03 等短请求也会被填充到指定 DLC。
        /// 当前默认刷写使用 DLC=8（每帧 8 字节），传输耗时较 64 字节模式显著增加。
        /// </remarks>
        private static bool SetCanFdTxDlc(byte dlc)
        {
            uint value = dlc;
            uds_status status = UDSApi.SetValue_2013(
                CHANNEL,
                uds_parameter.PUDS_PARAMETER_CAN_TX_DL,
                ref value,
                4);

            if (!UDSApi.StatusIsOk_2013(status))
            {
                Console.WriteLine($"⚠️ 设置 TX DLC={dlc} 失败: 0x{(uint)status:X8}");
                return false;
            }

            Console.WriteLine(dlc == 0
                ? "   CAN 发送 DLC 已恢复为自动（0）"
                : $"   CAN 发送 DLC 已设为 {dlc}（{GetDlcByteLength(dlc)} 字节）");
            return true;
        }

        /// <summary>
        /// 把 CAN / CAN FD 的 DLC 编码换算为字节长度，仅用于日志展示。
        /// </summary>
        /// <param name="dlc">DLC 编码值（0~15）。</param>
        /// <returns>该 DLC 对应的帧字节长度。</returns>
        private static int GetDlcByteLength(byte dlc)
        {
            // CAN FD 的 DLC 9~15 依次对应 12/16/20/24/32/48/64 字节，其余 DLC 等于字节数
            switch (dlc)
            {
                case 9: return 12;
                case 10: return 16;
                case 11: return 20;
                case 12: return 24;
                case 13: return 32;
                case 14: return 48;
                case 15: return 64;
                default: return dlc;
            }
        }

        /// <summary>
        /// 设置发送帧的填充字节值。成功抓包中我方发送帧以 0x00 填充，PCAN 默认为 0x55。
        /// </summary>
        /// <param name="paddingValue">填充字节值。</param>
        /// <returns>设置成功返回 true。</returns>
        private static bool SetCanPaddingValue(byte paddingValue)
        {
            uint value = paddingValue;
            uds_status status = UDSApi.SetValue_2013(
                CHANNEL,
                uds_parameter.PUDS_PARAMETER_CAN_PADDING_VALUE,
                ref value,
                4);

            if (!UDSApi.StatusIsOk_2013(status))
            {
                Console.WriteLine($"⚠️ 设置填充值 0x{paddingValue:X2} 失败: 0x{(uint)status:X8}");
                return false;
            }

            Console.WriteLine($"   CAN 发送填充值已设为 0x{paddingValue:X2}");
            return true;
        }

        /// <summary>
        /// 开启或关闭发送帧的强制填充。关闭后由 ISO-TP 按数据长度自动选择最小合法 DLC，
        /// 从而短请求保持 8 字节、连续帧可达 64 字节（与成功抓包 C:\ok.trc 的行为一致）。
        /// </summary>
        /// <param name="enabled">true 表示强制填充到 CAN_TX_DL；false 表示仅按最小合法 DLC 发送。</param>
        /// <returns>设置成功返回 true。</returns>
        private static bool SetCanDataPadding(bool enabled)
        {
            uint value = enabled ? 1u : 0u;
            uds_status status = UDSApi.SetValue_2013(
                CHANNEL,
                uds_parameter.PUDS_PARAMETER_CAN_DATA_PADDING,
                ref value,
                4);

            if (!UDSApi.StatusIsOk_2013(status))
            {
                Console.WriteLine($"⚠️ 设置数据填充={(enabled ? "开" : "关")} 失败: 0x{(uint)status:X8}");
                return false;
            }

            Console.WriteLine(enabled ? "   CAN 数据填充：开启" : "   CAN 数据填充：关闭（按最小合法 DLC 发送）");
            return true;
        }

        /// <summary>
        /// 构造功能寻址（0x7DF）请求的消息配置。
        /// </summary>
        /// <returns>target_type 为 FUNCTIONAL、目标地址为 0x33 的消息配置。</returns>
        static uds_msgconfig BuildFunctionalConfig()
        {
            uds_msgconfig config = new uds_msgconfig();
            config.can_id = FUNC_ID;
            // 与成功抓包 C:\ok.trc 一致：发送帧为 FD，不带 BRS
            config.can_msgtype = cantp_can_msgtype.PCANTP_CAN_MSGTYPE_STANDARD |
                                 cantp_can_msgtype.PCANTP_CAN_MSGTYPE_FD;
            config.type = uds_msgtype.PUDS_MSGTYPE_USDT;
            config.nai = new uds_netaddrinfo
            {
                protocol = uds_msgprotocol.PUDS_MSGPROTOCOL_ISO_15765_2_11B_NORMAL,
                target_type = cantp_isotp_addressing.PCANTP_ISOTP_ADDRESSING_FUNCTIONAL,
                source_addr = TESTER_ADDR,
                target_addr = FUNC_TARGET_ADDR,
                extension_addr = 0
            };
            return config;
        }

        /// <summary>
        /// 以功能寻址（0x7DF）发送一条 UDS 请求。
        /// </summary>
        /// <param name="udsData">从 SID 开始的纯 UDS 数据，不含任何 ISO-TP PCI 字节。</param>
        /// <param name="responseOptional">true 表示响应可选，超时只告警并视为成功。</param>
        /// <returns>发送成功返回 true；等待响应失败时按 <paramref name="responseOptional"/> 决定。</returns>
        static bool SendFunctionalRequest(byte[] udsData, bool responseOptional)
        {
            if (udsData == null || udsData.Length == 0)
            {
                Console.WriteLine("⚠️ 功能寻址报文为空，已跳过。");
                return false;
            }

            uds_msgconfig config = BuildFunctionalConfig();
            uds_msg reqMsg = new uds_msg();
            uds_msg respMsg = new uds_msg();
            uds_msg cfmMsg = new uds_msg();
            bool reqAllocated = false;
            bool respAllocated = false;
            bool cfmAllocated = false;

            try
            {
                if (!UDSApi.StatusIsOk_2013(UDSApi.MsgAlloc_2013(out reqMsg, config, (uint)udsData.Length)))
                {
                    Console.WriteLine("❌ 功能寻址消息分配失败。");
                    return false;
                }
                reqAllocated = true;

                if (reqMsg.links.service_id == IntPtr.Zero)
                {
                    Console.WriteLine("❌ 功能寻址消息数据区为空。");
                    return false;
                }
                for (int i = 0; i < udsData.Length; i++)
                {
                    Marshal.WriteByte(reqMsg.links.service_id, i, udsData[i]);
                }

                uds_status status = UDSApi.Write_2013(CHANNEL, ref reqMsg);
                if (!UDSApi.StatusIsOk_2013(status))
                {
                    Console.WriteLine($"❌ 功能寻址发送失败: 0x{(uint)status:X8}");
                    return false;
                }

                status = UDSApi.WaitForService_2013(CHANNEL, ref reqMsg, out respMsg, out cfmMsg);
                respAllocated = UDSApi.StatusIsOk_2013(status);
                cfmAllocated = respAllocated;

                if (!respAllocated)
                {
                    // 功能寻址下部分 ECU 不应答属正常，由调用方决定是否视为失败
                    if (responseOptional)
                    {
                        Console.WriteLine($"   (功能寻址无响应，已按可选处理: 0x{(uint)status:X8})");
                        return true;
                    }
                    Console.WriteLine($"❌ 功能寻址未收到响应: 0x{(uint)status:X8}");
                    return false;
                }

                int len = (int)GetMessageDataLength(respMsg);
                if (len <= 0) len = 8;
                Console.Write($"<<< [功能寻址响应] {len} 字节: ");
                for (int i = 0; i < len; i++)
                {
                    Console.Write($"{Marshal.ReadByte(respMsg.links.service_id, i):X2} ");
                }
                Console.WriteLine();
                return true;
            }
            finally
            {
                if (cfmAllocated) UDSApi.MsgFree_2013(ref cfmMsg);
                if (respAllocated) UDSApi.MsgFree_2013(ref respMsg);
                if (reqAllocated) UDSApi.MsgFree_2013(ref reqMsg);
            }
        }

        /// <summary>
        /// 发送一条任意 UDS 请求并打印 ECU 响应。
        /// </summary>
        /// <param name="udsData">从 SID 开始的纯 UDS 数据，不含任何 ISO-TP PCI 字节。</param>
        /// <remarks>
        /// 消息类型为 PUDS_MSGTYPE_USDT，PCI 封装、流控帧处理与 P2/P2* 超时等待全部由 PCAN-UDS 内部完成，
        /// 调用方只需提供 SID 及其后续参数，不得自行拼接 PCI。
        /// </remarks>
        static void SendUdsRequest(byte[] udsData)
        {
            if (udsData == null || udsData.Length == 0)
            {
                Console.WriteLine("⚠️ 报文为空，已跳过。");
                return;
            }

            uds_msgconfig config = BuildRequestConfig();

            uds_msg reqMsg = new uds_msg();
            uds_msg respMsg = new uds_msg();
            uds_msg cfmMsg = new uds_msg();
            bool reqAllocated = false;
            bool respAllocated = false;
            bool cfmAllocated = false;

            Stopwatch swTotal = Stopwatch.StartNew();
            try
            {
                // 长度传 UDS 数据本身的大小（不含 PCI），底层会按 ISO-TP 规则自行封装
                if (!UDSApi.StatusIsOk_2013(UDSApi.MsgAlloc_2013(out reqMsg, config, (uint)udsData.Length)))
                {
                    Console.WriteLine("❌ 消息缓冲区分配失败。");
                    return;
                }
                reqAllocated = true;

                // USDT 模式下 service_id 指向 SDU 起始处（即 SID 本身），逐字节填入用户输入的数据
                if (reqMsg.links.service_id == IntPtr.Zero)
                {
                    Console.WriteLine("❌ 消息数据区为空，无法写入。");
                    return;
                }
                for (int i = 0; i < udsData.Length; i++)
                {
                    Marshal.WriteByte(reqMsg.links.service_id, i, udsData[i]);
                }

                uds_status status = UDSApi.Write_2013(CHANNEL, ref reqMsg);
                if (!UDSApi.StatusIsOk_2013(status))
                {
                    Console.WriteLine($"❌ 发送失败: 0x{(uint)status:X8}");
                    return;
                }

                status = UDSApi.WaitForService_2013(CHANNEL, ref reqMsg, out respMsg, out cfmMsg);
                respAllocated = UDSApi.StatusIsOk_2013(status);
                cfmAllocated = respAllocated;
                swTotal.Stop();

                if (!respAllocated)
                {
                    Console.WriteLine($"❌ 未收到有效响应: 0x{(uint)status:X8}，耗时 {swTotal.Elapsed.TotalMilliseconds:F3} ms");
                    return;
                }

                // 底层数据指针为空时才会回退；正常情况下 length 就是 ECU 响应的真实字节数
                uint responseLenValue = GetMessageDataLength(respMsg);
                if (responseLenValue == 0) responseLenValue = 8;

                // 循环下标用 int：Marshal.ReadByte 的偏移参数是 int，用 uint 会触发 CS1503
                int responseLen = (int)responseLenValue;
                Console.Write($"<<< [接收成功] 响应 {responseLen} 字节: ");
                for (int i = 0; i < responseLen; i++)
                {
                    Console.Write($"{Marshal.ReadByte(respMsg.links.service_id, i):X2} ");
                }
                Console.WriteLine();
                Console.WriteLine($"   [耗时统计] 请求 → 响应: {swTotal.Elapsed.TotalMilliseconds:F3} ms");
            }
            finally
            {
                // 三个消息缓冲区必须成对释放，否则下一次请求会返回 PUDS_STATUS_MESSAGE_BUFFER_ALREADY_USED
                if (cfmAllocated) UDSApi.MsgFree_2013(ref cfmMsg);
                if (respAllocated) UDSApi.MsgFree_2013(ref respMsg);
                if (reqAllocated) UDSApi.MsgFree_2013(ref reqMsg);
            }
        }

        /// <summary>
        /// 把十六进制文本解析为字节数组。
        /// </summary>
        /// <param name="input">用户输入的文本，如 "10 03"、"22,F1,90" 或不分隔的 "1003"。</param>
        /// <param name="data">解析成功时输出字节数组；失败时为 null。</param>
        /// <param name="error">解析失败的原因描述；成功时为空字符串。</param>
        /// <returns>解析成功返回 true，否则返回 false。</returns>
        static bool TryParseHexBytes(string input, out byte[] data, out string error)
        {
            data = null;
            error = string.Empty;

            if (string.IsNullOrWhiteSpace(input))
            {
                error = "输入为空";
                return false;
            }

            // 逗号统一换成空格，后面只需按空白切分
            string normalized = input.Replace(',', ' ').Trim();
            string[] parts;

            if (normalized.IndexOf(' ') < 0)
            {
                // 无分隔符时按每 2 个字符切分，兼容 "1003" 这类紧凑写法；字符数为奇数说明输错了
                if (normalized.Length % 2 != 0)
                {
                    error = "无分隔符时字符数必须为偶数（如 1003）";
                    return false;
                }
                parts = new string[normalized.Length / 2];
                for (int i = 0; i < parts.Length; i++)
                {
                    parts[i] = normalized.Substring(i * 2, 2);
                }
            }
            else
            {
                parts = normalized.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            }

            List<byte> bytes = new List<byte>(parts.Length);
            foreach (string part in parts)
            {
                byte value;
                // 每段只允许 1~2 位，避免把 "1004" 这类错写静默截断成 0x00
                if (part.Length > 2 ||
                    !byte.TryParse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out value))
                {
                    error = $"存在非法十六进制片段：{part}";
                    return false;
                }
                bytes.Add(value);
            }

            // ISO-TP 单次传输上限 4095 字节（PCANTP_MAX_LENGTH_ISOTP2004），避免误粘贴超长文本导致底层异常
            const int MaxUdsLength = 4095;
            if (bytes.Count > MaxUdsLength)
            {
                error = $"报文长度 {bytes.Count} 字节超过上限 {MaxUdsLength} 字节";
                return false;
            }

            data = bytes.ToArray();
            return true;
        }

        /// <summary>
        /// 读取消息的实际数据长度（字节数）。
        /// </summary>
        /// <param name="msg">已接收的 UDS 消息，其底层 cantp_msg 保存真实帧长。</param>
        /// <returns>实际数据字节数；底层数据指针为空时返回 0，由调用方决定回退值。</returns>
        static uint GetMessageDataLength(uds_msg msg)
        {
            // msgdata 是 IntPtr 裸指针，必须由 Msgdata_any_Copy 内部执行 PtrToStructure 才能读到 length；
            // 直接对指针调用 GetType() 只会得到 System.IntPtr，永远找不到 canfd/length 字段（原实现的缺陷）。
            // cantp_msgdata、_can、_canfd、_isotp 四种结构体的前五个字段（flags、length、data、netstatus、options）
            // 布局一致，故用 any 形态取 length 对任意消息类型都安全，无需按 msg.type 分支。
            if (msg.msg.Msgdata == IntPtr.Zero) return 0;
            return msg.msg.Msgdata_any_Copy.length;
        }

        static bool SetupMappings()
        {
            // 两条 mapping 都要尝试添加，任一条失败都打印具体错误码，避免静默退出
            bool ok = true;

            uds_mapping mapTx = new uds_mapping
            {
                can_id = TX_ID,
                can_id_flow_ctrl = RX_ID,
                can_msgtype = cantp_can_msgtype.PCANTP_CAN_MSGTYPE_STANDARD,
                // 0 = 不覆盖全局参数，由 PCAN-ISO-TP 按数据长度自动选最接近的合法 DLC
                // T68LOG.csv 实测帧长：10 03 为 8 字节、31 01 02 03 为 8 字节、34 为 16 字节、36 为 64 字节
                // 注：写 15 会把 31 01 02 03 这类 4 字节报文撑成 64 字节填充帧，ECU 不回响应导致刷写卡住
                can_tx_dlc = 0,
                nai = new uds_netaddrinfo { protocol = uds_msgprotocol.PUDS_MSGPROTOCOL_ISO_15765_2_11B_NORMAL, target_type = cantp_isotp_addressing.PCANTP_ISOTP_ADDRESSING_PHYSICAL, source_addr = TESTER_ADDR, target_addr = ECU_ADDR }
            };
            uds_status statusTx = UDSApi.AddMapping_2013(CHANNEL, ref mapTx);
            if (!UDSApi.StatusIsOk_2013(statusTx))
            {
                Console.WriteLine($"❌ 添加物理请求 mapping(0x{TX_ID:X3}) 失败: 0x{(uint)statusTx:X8}");
                ok = false;
            }

            uds_mapping mapRx = new uds_mapping
            {
                can_id = RX_ID,
                can_id_flow_ctrl = TX_ID,
                can_msgtype = cantp_can_msgtype.PCANTP_CAN_MSGTYPE_STANDARD,
                can_tx_dlc = 8,   // 该 mapping 上我们发送的是流控帧 FC，按 log 保持 8 字节短帧
                nai = new uds_netaddrinfo { protocol = uds_msgprotocol.PUDS_MSGPROTOCOL_ISO_15765_2_11B_NORMAL, target_type = cantp_isotp_addressing.PCANTP_ISOTP_ADDRESSING_PHYSICAL, source_addr = ECU_ADDR, target_addr = TESTER_ADDR }
            };
            // 注意：0x7DF 功能寻址 mapping 由 PCAN-UDS 在通道初始化时自动配置
            // （手册 p.770：CAN ID 0x7DF from Source 0xF1 to Target 0x33），
            // 此处重复 AddMapping 会返回 MAPPING_ALREADY_INITIALIZED 并导致整个映射建立失败，
            // 因此发送功能寻址报文只需用 BuildFunctionalConfig() 构造 config，不再注册 mapping。

            uds_status statusRx = UDSApi.AddMapping_2013(CHANNEL, ref mapRx);
            if (!UDSApi.StatusIsOk_2013(statusRx))
            {
                Console.WriteLine($"❌ 添加物理响应 mapping(0x{RX_ID:X3}) 失败: 0x{(uint)statusRx:X8}");
                ok = false;
            }

            if (ok)
            {
                Console.WriteLine("   mapping 已建立：TX 动态 DLC（刷写时切换为 15=64 字节），RX 流控帧 DLC=8");
            }

            return ok;
        }

    }
}

namespace PCANUDS.Flash
{
    /// <summary>
    /// 刷写流程的可调参数，集中定义便于适配不同 ECU 的例程与格式约定。
    /// </summary>
    public static class FlashConfig
    {
        /// <summary>扩展诊断会话子功能值（0x10 03）。</summary>
        public const byte ExtendedSession = 0x03;

        /// <summary>编程会话子功能值（0x10 02），刷写必须在编程会话下进行。</summary>
        public const byte ProgrammingSession = 0x02;

        /// <summary>安全访问等级：取自 T68LOG.csv 的真实值 0x11（请求种子 27 11，发送密钥 27 12）。</summary>
        public const byte SecurityAccessLevel = 0x11;

        /// <summary>擦除内存例程标识（RoutineControl 0xFF00，ISO 14229-1 的 eraseMemory）。</summary>
        public const ushort EraseRoutineId = 0xFF00;

        /// <summary>编程依赖校验例程标识（0x0202，各 OEM 可能不同，需按 ECU 规范调整）。</summary>
        public const ushort CheckRoutineId = 0x0202;

        /// <summary>数据格式标识：高半字节压缩方法、低半字节加密方法，0x00 表示均不使用。</summary>
        public const byte DataFormatIdentifier = 0x00;

        /// <summary>地址与长度格式标识：高半字节为地址字节数、低半字节为长度字节数，0x44 即 4+4。</summary>
        public const byte AddressAndLengthFormatIdentifier = 0x44;

        /// <summary>
        /// 写指纹（2E F1 84）数据，取自 T68LOG.csv：日期部分为 FF 24 09 25，其余字节按 log 固定。
        /// 换版本或改日期时修改此数组即可，长度 13 字节（SID + DID + 9 字节数据）。
        /// </summary>
        public static readonly byte[] FingerprintData = new byte[]
        {
            0x2E, 0xF1, 0x84, 0xFF, 0x24, 0x09, 0x25, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF
        };
    }

    /// <summary>
    /// Intel HEX（.hex）解析器：把地址/数据记录还原为一段连续内存镜像。
    /// </summary>
    /// <remarks>支持记录类型 00（数据）、01（结束）、02（扩展段地址）、04（扩展线性地址）。</remarks>
    public static class HexFileParser
    {
        private const int MaxWarnings = 10;

        private static List<string> s_warnings = new List<string>();

        /// <summary>最近一次成功解析得到的镜像起始地址，对应返回数组下标 0。</summary>
        public static uint BaseAddress { get; private set; }

        /// <summary>最近一次解析产生的告警（地址空洞、未知记录类型等）。</summary>
        public static IReadOnlyList<string> LastWarnings
        {
            get { return s_warnings; }
        }

        /// <summary>
        /// 解析 Intel HEX 文件并返回从 <see cref="BaseAddress"/> 开始的连续镜像。
        /// </summary>
        /// <param name="path">.hex 文件完整路径。</param>
        /// <returns>镜像字节数组，未被数据覆盖的地址填 0xFF（Flash 擦除态）。</returns>
        /// <exception cref="ArgumentException">路径为空。</exception>
        /// <exception cref="FileNotFoundException">文件不存在。</exception>
        /// <exception cref="FormatException">格式非法、校验和错误或文件无数据记录。</exception>
        public static byte[] Parse(string path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                throw new ArgumentException("hex 文件路径为空。", nameof(path));
            }
            if (!File.Exists(path))
            {
                throw new FileNotFoundException("找不到 hex 文件：" + path, path);
            }

            s_warnings = new List<string>();
            SortedDictionary<uint, byte> image = new SortedDictionary<uint, byte>();
            uint segmentBase = 0;
            uint linearBase = 0;
            bool endOfFile = false;

            string[] lines = File.ReadAllLines(path, Encoding.ASCII);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0)
                {
                    continue;
                }
                if (endOfFile)
                {
                    AddWarning("第 " + (i + 1) + " 行位于 EOF 之后，已忽略。");
                    continue;
                }
                ParseRecord(line, i + 1, image, ref segmentBase, ref linearBase, ref endOfFile);
            }

            if (image.Count == 0)
            {
                throw new FormatException("hex 文件不含任何数据记录（类型 00），无法用于刷写。");
            }

            return BuildImage(image);
        }

        /// <summary>
        /// 解析单行记录并写入镜像字典。
        /// </summary>
        /// <param name="line">记录行（已去首尾空白）。</param>
        /// <param name="lineNo">行号，从 1 开始，仅用于错误信息。</param>
        /// <param name="image">地址到字节的映射，解析结果写入此处。</param>
        /// <param name="segmentBase">类型 02 提供的扩展段基址。</param>
        /// <param name="linearBase">类型 04 提供的扩展线性基址。</param>
        /// <param name="endOfFile">遇到类型 01 时置 true。</param>
        /// <exception cref="FormatException">记录格式、长度或校验和非法。</exception>
        private static void ParseRecord(string line, int lineNo, SortedDictionary<uint, byte> image,
            ref uint segmentBase, ref uint linearBase, ref bool endOfFile)
        {
            if (line[0] != ':')
            {
                throw new FormatException("第 " + lineNo + " 行不以冒号开头：" + line);
            }

            string hex = line.Substring(1);
            if (hex.Length < 10 || hex.Length % 2 != 0)
            {
                throw new FormatException("第 " + lineNo + " 行长度非法：" + line);
            }

            byte[] raw = new byte[hex.Length / 2];
            for (int i = 0; i < raw.Length; i++)
            {
                if (!byte.TryParse(hex.Substring(i * 2, 2), NumberStyles.HexNumber,
                        CultureInfo.InvariantCulture, out raw[i]))
                {
                    throw new FormatException("第 " + lineNo + " 行含非十六进制字符：" + line);
                }
            }

            // 校验和：全部字节（含校验字节）相加后低 8 位必须为 0
            byte sum = 0;
            for (int i = 0; i < raw.Length; i++)
            {
                sum += raw[i];
            }
            if (sum != 0)
            {
                throw new FormatException("第 " + lineNo + " 行校验和错误，文件可能已损坏：" + line);
            }

            byte length = raw[0];
            if (raw.Length != length + 5)
            {
                throw new FormatException("第 " + lineNo + " 行数据长度与声明不符：" + line);
            }

            ushort offset = (ushort)((raw[1] << 8) | raw[2]);
            byte recordType = raw[3];

            switch (recordType)
            {
                case 0x00:
                    if (length == 0)
                    {
                        break;
                    }
                    uint recordBase = linearBase + segmentBase;
                    for (int i = 0; i < length; i++)
                    {
                        image[recordBase + offset + (uint)i] = raw[4 + i];
                    }
                    break;

                case 0x01:
                    endOfFile = true;
                    break;

                case 0x02:
                    if (length < 2 || raw.Length < 6)
                    {
                        throw new FormatException("第 " + lineNo + " 行的扩展段地址记录数据不足 2 字节：" + line);
                    }
                    segmentBase = (uint)(((raw[4] << 8) | raw[5]) << 4);
                    linearBase = 0;
                    break;

                case 0x04:
                    if (length < 2 || raw.Length < 6)
                    {
                        throw new FormatException("第 " + lineNo + " 行的扩展线性地址记录数据不足 2 字节：" + line);
                    }
                    linearBase = (uint)(((raw[4] << 8) | raw[5]) << 16);
                    segmentBase = 0;
                    break;

                case 0x03:
                case 0x05:
                    break;

                default:
                    AddWarning("第 " + lineNo + " 行记录类型 0x" + recordType.ToString("X2") + " 未识别，已忽略。");
                    break;
            }
        }

        /// <summary>
        /// 把稀疏映射压成连续镜像，空洞填 0xFF。
        /// </summary>
        /// <param name="image">按地址排序的映射。</param>
        /// <returns>从 <see cref="BaseAddress"/> 开始的连续数据。</returns>
        /// <exception cref="FormatException">镜像跨度超出可分配范围。</exception>
        private static byte[] BuildImage(SortedDictionary<uint, byte> image)
        {
            uint min = 0;
            uint max = 0;
            bool first = true;

            foreach (uint address in image.Keys)
            {
                if (first)
                {
                    min = address;
                    max = address;
                    first = false;
                }
                else if (address > max)
                {
                    max = address;
                }
            }

            BaseAddress = min;

            long size = (long)max - min + 1;
            if (size <= 0 || size > int.MaxValue)
            {
                throw new FormatException("镜像跨度异常：0x" + min.ToString("X8") + " - 0x" + max.ToString("X8"));
            }

            byte[] buffer = new byte[(int)size];
            // 未覆盖区域保持 0xFF，避免把 0x00 误写进未编程区
            for (int i = 0; i < buffer.Length; i++)
            {
                buffer[i] = 0xFF;
            }
            foreach (KeyValuePair<uint, byte> pair in image)
            {
                buffer[(long)pair.Key - min] = pair.Value;
            }

            // 统计地址空洞，便于判断 hex 是否被裁剪过
            uint previous = 0;
            bool hasPrevious = false;
            foreach (uint address in image.Keys)
            {
                if (hasPrevious && address > previous + 1)
                {
                    AddWarning("地址 0x" + (previous + 1).ToString("X8") + " - 0x" + (address - 1).ToString("X8")
                        + " 共 " + (address - previous - 1) + " 字节无数据，已按 0xFF 填充。");
                }
                previous = address;
                hasPrevious = true;
            }

            return buffer;
        }

        /// <summary>
        /// 追加一条解析告警，超过上限后丢弃。
        /// </summary>
        /// <param name="message">告警内容。</param>
        private static void AddWarning(string message)
        {
            if (s_warnings.Count < MaxWarnings)
            {
                s_warnings.Add(message);
            }
        }
    }

    /// <summary>
    /// UDS 刷写流程编排器：按 ISO 14229-1 顺序驱动会话、安全访问、擦除、下载、校验与复位。
    /// </summary>
    /// <remarks>
    /// 请求全部走 PCAN-UDS 的 Svc 高层方法，ISO-TP 的 PCI、流控帧与 P2/P2*（含 NRC 0x78）由 API 处理。
    /// </remarks>
    public sealed class UdsFlasher
    {
        /// <summary>
        /// 创建完成请求的委托，用于把各 Svc 调用统一交给 <see cref="ExecuteStep"/> 执行。
        /// </summary>
        /// <param name="request">输出：API 分配的请求消息。</param>
        /// <returns>PCAN-UDS 状态码。</returns>
        private delegate uds_status RequestSender(out uds_msg request);

        private readonly cantp_handle _channel;
        private readonly uds_msgconfig _config;
        private readonly Action<string> _log;

        /// <summary>
        /// 种子到密钥的计算委托。默认返回全 0 占位值，正式刷写前必须替换为 ECU 厂商算法。
        /// </summary>
        public static Func<byte[], byte[]> SeedToKey { get; set; }

        /// <summary>
        /// 创建刷写编排器。
        /// </summary>
        /// <param name="channel">已初始化的 PUDS 通道句柄。</param>
        /// <param name="config">请求消息配置（USDT、物理寻址等）。</param>
        /// <param name="log">日志输出回调。</param>
        /// <exception cref="ArgumentNullException"><paramref name="log"/> 为 null。</exception>
        public UdsFlasher(cantp_handle channel, uds_msgconfig config, Action<string> log)
        {
            _channel = channel;
            _config = config;
            _log = log ?? throw new ArgumentNullException(nameof(log));
        }

        /// <summary>
        /// 执行完整刷写流程。
        /// </summary>
        /// <param name="image">待写入镜像，索引 0 对应 <paramref name="baseAddress"/>。</param>
        /// <param name="baseAddress">镜像在 ECU Flash 中的起始地址。</param>
        /// <returns>全部关键步骤成功返回 true。</returns>
        public bool Run(byte[] image, uint baseAddress)
        {
            if (image == null || image.Length == 0)
            {
                _log("❌ 镜像数据为空，无法刷写。");
                return false;
            }

            _log("开始刷写：起始地址 0x" + baseAddress.ToString("X8") + "，共 " + image.Length + " 字节");

            if (!ExecuteStep("10 02 进入编程会话", delegate (out uds_msg r)
            {
                return UDSApi.SvcDiagnosticSessionControl_2013(_channel, _config, out r,
                    UDSApi.uds_svc_param_dsc.PUDS_SVC_PARAM_DSC_ECUPS);
            }))
            {
                return false;
            }

            if (!SecurityAccess())
            {
                return false;
            }

            if (!ExecuteStep("31 01 FF00 擦除内存", delegate (out uds_msg r)
            {
                return UDSApi.SvcRoutineControl_2013(_channel, _config, out r,
                    UDSApi.uds_svc_param_rc.PUDS_SVC_PARAM_RC_STR,
                    (UDSApi.uds_svc_param_rc_rid)FlashConfig.EraseRoutineId);
            }))
            {
                return false;
            }

            int maxBlockLength;
            if (!RequestDownload(baseAddress, (uint)image.Length, out maxBlockLength))
            {
                return false;
            }

            if (!TransferData(image, maxBlockLength))
            {
                return false;
            }

            if (!ExecuteStep("37 请求传输退出", delegate (out uds_msg r)
            {
                return UDSApi.SvcRequestTransferExit_2013(_channel, _config, out r);
            }))
            {
                return false;
            }

            // 校验例程属 OEM 依赖项，失败只告警，不阻断复位
            if (!ExecuteStep("31 01 0202 校验编程完整性", delegate (out uds_msg r)
            {
                return UDSApi.SvcRoutineControl_2013(_channel, _config, out r,
                    UDSApi.uds_svc_param_rc.PUDS_SVC_PARAM_RC_STR,
                    (UDSApi.uds_svc_param_rc_rid)FlashConfig.CheckRoutineId);
            }))
            {
                _log("⚠️ 校验例程未通过，若 ECU 规范要求强校验请检查 CheckRoutineId。");
            }

            ExecuteStep("11 01 ECU 硬复位", delegate (out uds_msg r)
            {
                return UDSApi.SvcECUReset_2013(_channel, _config, out r,
                    UDSApi.uds_svc_param_er.PUDS_SVC_PARAM_ER_HR);
            });

            _log("✅ 刷写流程结束。");
            return true;
        }

        /// <summary>
        /// 统一执行「发送请求 → 等待响应 → 释放资源」的重复流程。
        /// </summary>
        /// <param name="stepName">步骤名称，用于日志。</param>
        /// <param name="send">构造并发送请求的委托。</param>
        /// <returns>收到正响应返回 true。</returns>
        private bool ExecuteStep(string stepName, RequestSender send, Action<uds_msg> onResponse = null)
        {
            uds_msg request = new uds_msg();
            uds_msg response = new uds_msg();
            uds_msg confirmation = new uds_msg();
            bool reqOk = false;
            bool respOk = false;

            try
            {
                uds_status status = send(out request);
                reqOk = UDSApi.StatusIsOk_2013(status);
                if (!reqOk)
                {
                    _log("❌ " + stepName + "：请求失败 " + FormatStatus(status));
                    return false;
                }

                status = UDSApi.WaitForService_2013(_channel, ref request, out response, out confirmation);
                respOk = UDSApi.StatusIsOk_2013(status);
                if (!respOk)
                {
                    _log("❌ " + stepName + "：未收到正响应 " + FormatStatus(status));
                    return false;
                }

                // 响应解析必须放在释放之前，否则 links.service_id 已失效
                if (onResponse != null)
                {
                    onResponse(response);
                }

                _log("✅ " + stepName);
                return true;
            }
            finally
            {
                // 三个缓冲区必须成对释放，否则下一次请求会报 MESSAGE_BUFFER_ALREADY_USED
                if (respOk)
                {
                    UDSApi.MsgFree_2013(ref confirmation);
                    UDSApi.MsgFree_2013(ref response);
                }
                if (reqOk)
                {
                    UDSApi.MsgFree_2013(ref request);
                }
            }
        }

        /// <summary>
        /// 完成安全访问：27 01 请求种子，经 <see cref="SeedToKey"/> 计算后 27 02 发送密钥。
        /// </summary>
        /// <returns>密钥被接受返回 true。</returns>
        private bool SecurityAccess()
        {
            byte[] seed = null;

            if (!ExecuteStep("27 01 请求种子", delegate (out uds_msg r)
            {
                return UDSApi.SvcSecurityAccess_2013(_channel, _config, out r, FlashConfig.SecurityAccessLevel);
            }, delegate (uds_msg resp)
            {
                // 响应格式 67 <level> <seed...>，前两字节是 SID 与子功能
                uint length = GetResponseLength(resp);
                if (length < 3)
                {
                    _log("❌ 27 01 响应长度 " + length + " 异常，无法取得种子。");
                    return;
                }

                seed = new byte[length - 2];
                for (int i = 0; i < seed.Length; i++)
                {
                    seed[i] = Marshal.ReadByte(resp.links.service_id, i + 2);
                }
            }))
            {
                return false;
            }

            if (seed == null || seed.Length == 0)
            {
                return false;
            }

            byte[] key;
            if (SeedToKey == null)
            {
                // TODO: 通过 UdsFlasher.SeedToKey 注入 ECU 厂商的 seed→key 算法
                key = new byte[seed.Length];
                _log("⚠️ 安全算法未配置，使用占位值（全 0），如 ECU 拒绝请替换 SeedToKey。");
            }
            else
            {
                // DLL 调用可能抛异常（位数不匹配、返回值异常等），这里转成可读日志并中止刷写
                try
                {
                    key = SeedToKey(seed);
                }
                catch (Exception ex)
                {
                    _log("❌ 安全算法调用失败：" + ex.Message);
                    return false;
                }

                if (key == null || key.Length == 0)
                {
                    _log("❌ 安全算法返回了空密钥。");
                    return false;
                }
            }

            byte keyLevel = (byte)(FlashConfig.SecurityAccessLevel + 1);
            return ExecuteStep("27 02 发送密钥", delegate (out uds_msg r)
            {
                return UDSApi.SvcSecurityAccess_2013(_channel, _config, out r, keyLevel, key, (uint)key.Length);
            });
        }

        /// <summary>
        /// 发送 34 请求下载并从正响应解析单块最大长度。
        /// </summary>
        /// <param name="address">写入起始地址。</param>
        /// <param name="size">待写入总长度。</param>
        /// <param name="maxBlockLength">输出：ECU 允许的 maxNumberOfBlockLength（含 SID 与块序号）。</param>
        /// <returns>成功返回 true。</returns>
        private bool RequestDownload(uint address, uint size, out int maxBlockLength)
        {
            maxBlockLength = 0;
            // 匿名方法不能捕获 out 参数，先用局部变量中转，成功后再回填
            int parsedMaxBlock = 0;

            // 地址与长度的字节数由 ALFID 高低半字节决定（0x44 即 4 字节 / 4 字节）
            byte addressSize = (byte)((FlashConfig.AddressAndLengthFormatIdentifier >> 4) & 0x0F);
            byte sizeSize = (byte)(FlashConfig.AddressAndLengthFormatIdentifier & 0x0F);
            byte[] addressBuffer = ToBigEndian(address, addressSize);
            byte[] sizeBuffer = ToBigEndian(size, sizeSize);

            if (!ExecuteStep("34 请求下载", delegate (out uds_msg r)
            {
                return UDSApi.SvcRequestDownload_2013(_channel, _config, out r,
                    (byte)((FlashConfig.DataFormatIdentifier >> 4) & 0x0F),
                    (byte)(FlashConfig.DataFormatIdentifier & 0x0F),
                    addressBuffer, addressSize, sizeBuffer, sizeSize);
            }, delegate (uds_msg resp)
            {
                // 响应格式 74 <lengthFormatIdentifier> <maxNumberOfBlockLength...>
                uint length = GetResponseLength(resp);
                if (length < 3)
                {
                    _log("❌ 34 响应长度 " + length + " 异常，无法解析 maxNumberOfBlockLength。");
                    return;
                }

                byte lengthFormat = Marshal.ReadByte(resp.links.service_id, 1);
                int byteCount = (lengthFormat >> 4) & 0x0F;
                if (byteCount == 0)
                {
                    // 少数 ECU 把字节数放在低半字节，做一次兼容
                    byteCount = lengthFormat & 0x0F;
                }
                if (byteCount == 0 || byteCount > 4)
                {
                    byteCount = 2;
                }

                uint maxBlock = 0;
                for (int i = 0; i < byteCount; i++)
                {
                    maxBlock = (maxBlock << 8) | Marshal.ReadByte(resp.links.service_id, 2 + i);
                }
                parsedMaxBlock = (int)maxBlock;
            }))
            {
                return false;
            }

            maxBlockLength = parsedMaxBlock;

            if (maxBlockLength <= 2)
            {
                _log("❌ 34 返回的 maxNumberOfBlockLength=" + maxBlockLength + " 过小，无法承载数据。");
                return false;
            }

            _log("   下载参数：地址 0x" + address.ToString("X8") + "，长度 " + size
                + " 字节，单块上限 " + maxBlockLength + " 字节");
            return true;
        }

        /// <summary>
        /// 循环发送 36 传输数据，直到镜像全部发完。
        /// </summary>
        /// <param name="image">待传输镜像。</param>
        /// <param name="maxBlockLength">34 响应给出的单块上限。</param>
        /// <returns>全部块成功返回 true。</returns>
        private bool TransferData(byte[] image, int maxBlockLength)
        {
            // 36 报文里 SID 与块序号各占 1 字节，数据区需再减 2
            int chunkSize = maxBlockLength - 2;
            const int MaxPayload = 4093;   // ISO-TP 单次 4095 字节上限，扣除 SID 与块序号
            if (chunkSize > MaxPayload)
            {
                chunkSize = MaxPayload;
            }
            if (chunkSize <= 0)
            {
                _log("❌ 单块上限 " + maxBlockLength + " 不足以容纳 1 字节数据。");
                return false;
            }

            byte sequence = 0x01;
            int offset = 0;
            int blockIndex = 0;

            while (offset < image.Length)
            {
                int count = Math.Min(chunkSize, image.Length - offset);
                byte[] chunk = new byte[count];
                Array.Copy(image, offset, chunk, 0, count);

                byte currentSequence = sequence;
                if (!ExecuteStep("36 传输数据（块 0x" + currentSequence.ToString("X2") + "）", delegate (out uds_msg r)
                {
                    return UDSApi.SvcTransferData_2013(_channel, _config, out r, currentSequence, chunk, (uint)count);
                }))
                {
                    return false;
                }

                offset += count;
                _log("   进度 " + offset + "/" + image.Length + " 字节（"
                    + (offset * 100.0 / image.Length).ToString("F1") + "%）");

                // 块序号从 01 起递增，到 FF 后按 ISO 14229 规定回绕为 00
                sequence = sequence == 0xFF ? (byte)0x00 : (byte)(sequence + 1);

                // 每 64 块插入一次保活，避免长耗时传输期间 ECU 因 S3 超时退出编程会话
                blockIndex++;
                if (blockIndex % 64 == 0)
                {
                    SendRaw("3E 80 传输中保活", _config, new byte[] { 0x3E, 0x80 }, true);
                }
            }

            return true;
        }

        /// <summary>
        /// 读取响应消息的实际数据长度。
        /// </summary>
        /// <param name="msg">已接收的响应消息。</param>
        /// <returns>字节数；底层数据指针为空时返回 0。</returns>
        private static uint GetResponseLength(uds_msg msg)
        {
            // msgdata 是 IntPtr 裸指针，必须由 Msgdata_any_Copy 内部做 PtrToStructure 才能读到 length
            if (msg.msg.Msgdata == IntPtr.Zero)
            {
                return 0;
            }
            return msg.msg.Msgdata_any_Copy.length;
        }

        /// <summary>
        /// 把无符号整数按大端序填充为指定字节数。
        /// </summary>
        /// <param name="value">待转换数值。</param>
        /// <param name="size">目标字节数（1~4）。</param>
        /// <returns>大端序字节数组。</returns>
        private static byte[] ToBigEndian(uint value, int size)
        {
            if (size <= 0 || size > 4)
            {
                size = 4;
            }
            byte[] buffer = new byte[size];
            for (int i = 0; i < size; i++)
            {
                buffer[size - 1 - i] = (byte)((value >> (8 * i)) & 0xFF);
            }
            return buffer;
        }

        /// <summary>
        /// 把 uds_status 格式化为十六进制文本。
        /// </summary>
        /// <param name="status">PCAN-UDS 状态码。</param>
        /// <returns>形如 0x00000000 的字符串。</returns>
        private static string FormatStatus(uds_status status)
        {
            return "0x" + ((uint)status).ToString("X8");
        }

        /// <summary>
        /// 计算标准 CRC-32（ISO-HDLC）：初值 0xFFFFFFFF、反射多项式 0xEDB88320、结果按位取反。
        /// </summary>
        /// <param name="data">待计算的数据，通常为 hex 解析出的完整镜像。</param>
        /// <returns>32 位校验值，按大端序填入 31 01 02 02 的参数。</returns>
        private static uint ComputeCrc32(byte[] data)
        {
            uint crc = 0xFFFFFFFFu;
            foreach (byte b in data)
            {
                crc ^= b;
                for (int i = 0; i < 8; i++)
                {
                    // 最低位为 1 时右移后异或反射多项式，否则直接右移
                    crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320u : crc >> 1;
                }
            }
            return ~crc;
        }

        /// <summary>
        /// 以原始 UDS 数据发送一条请求（不含 PCI），用于 Svc 高层方法未覆盖的服务。
        /// </summary>
        /// <param name="stepName">步骤名称，用于日志。</param>
        /// <param name="config">消息配置，决定物理还是功能寻址。</param>
        /// <param name="udsData">从 SID 开始的纯 UDS 数据。</param>
        /// <param name="responseOptional">true 表示响应可选，超时只告警并视为成功。</param>
        /// <param name="onResponse">可选：收到正响应后的解析回调，在释放缓冲区之前执行。</param>
        /// <returns>成功返回 true。</returns>
        private bool SendRaw(string stepName, uds_msgconfig config, byte[] udsData, bool responseOptional,
                             Action<uds_msg> onResponse = null)
        {
            uds_msg request = new uds_msg();
            uds_msg response = new uds_msg();
            uds_msg confirmation = new uds_msg();
            bool reqOk = false;
            bool respOk = false;

            try
            {
                if (!UDSApi.StatusIsOk_2013(UDSApi.MsgAlloc_2013(out request, config, (uint)udsData.Length)))
                {
                    _log("❌ " + stepName + "：消息分配失败");
                    return false;
                }
                reqOk = true;

                if (request.links.service_id == IntPtr.Zero)
                {
                    _log("❌ " + stepName + "：消息数据区为空");
                    return false;
                }
                for (int i = 0; i < udsData.Length; i++)
                {
                    Marshal.WriteByte(request.links.service_id, i, udsData[i]);
                }

                uds_status status = UDSApi.Write_2013(_channel, ref request);
                if (!UDSApi.StatusIsOk_2013(status))
                {
                    _log("❌ " + stepName + "：发送失败 " + FormatStatus(status));
                    return false;
                }

                status = UDSApi.WaitForService_2013(_channel, ref request, out response, out confirmation);
                respOk = UDSApi.StatusIsOk_2013(status);

                if (!respOk)
                {
                    // 功能寻址下部分 ECU 不应答属正常，由调用方决定是否视为失败
                    if (responseOptional)
                    {
                        _log("✅ " + stepName + "（无响应，按可选处理）");
                        return true;
                    }
                    _log("❌ " + stepName + "：未收到正响应 " + FormatStatus(status));
                    return false;
                }

                // 响应解析必须在释放缓冲区之前执行，否则 links.service_id 已失效
                if (onResponse != null)
                {
                    onResponse(response);
                }

                _log("✅ " + stepName);
                return true;
            }
            finally
            {
                if (respOk)
                {
                    UDSApi.MsgFree_2013(ref confirmation);
                    UDSApi.MsgFree_2013(ref response);
                }
                if (reqOk)
                {
                    UDSApi.MsgFree_2013(ref request);
                }
            }
        }

        /// <summary>
        /// 按 T68LOG.csv 的真实序列刷写 FlashDriver（只到 31 01 02 02 校验为止）。
        /// </summary>
        /// <param name="image">驱动镜像数据。</param>
        /// <param name="baseAddress">驱动在 RAM 中的加载地址（本例 0x2000DD00）。</param>
        /// <returns>全部步骤成功返回 true。</returns>
        /// <remarks>
        /// 不包含应用区擦除、应用下载与 ECU 复位，这三步需按 ECU 规范另行实现。
        /// </remarks>
        public bool RunFlashDriver(byte[] image, uint baseAddress)
        {
            if (image == null || image.Length == 0)
            {
                _log("❌ 驱动镜像为空，无法刷写。");
                return false;
            }

            _log("开始刷写 FlashDriver：地址 0x" + baseAddress.ToString("X8") + "，长度 " + image.Length + " 字节");

            if (!SendRaw("3E 00 保活", _config, new byte[] { 0x3E, 0x00 }, true)) return false;
            // 刷 driver 保留扩展会话切换，应用刷写路径（PrepareProgrammingSession）不再发送 10 03
            if (!SendRaw("10 03 扩展诊断会话", _config, new byte[] { 0x10, 0x03 }, false)) return false;
            // 31 01 02 03 与 85 02 是 10 02 的前置条件，缺失时 ECU 会回 NRC 0x22（conditionsNotCorrect）
            if (!SendRaw("31 01 02 03 编程依赖检查", _config, new byte[] { 0x31, 0x01, 0x02, 0x03 }, false)) return false;
            if (!SendRaw("85 02 关闭 DTC 设置", _config, new byte[] { 0x85, 0x02 }, true)) return false;
            if (!SendRaw("28 03 01 关闭通信", _config, new byte[] { 0x28, 0x03, 0x01 }, true)) return false;
            if (!SendRaw("10 02 编程会话", _config, new byte[] { 0x10, 0x02 }, false)) return false;

            if (!SecurityAccess()) return false;

            // 指纹：日期/版本字段由 FlashConfig.FingerprintData 提供，如需变更只改那一个常量
            byte[] fingerprint = FlashConfig.FingerprintData;
            if (!SendRaw("2E F1 84 写指纹", _config, fingerprint, false)) return false;

            int maxBlockLength;
            if (!RequestDownload(baseAddress, (uint)image.Length, out maxBlockLength)) return false;
            if (!TransferData(image, maxBlockLength)) return false;

            if (!ExecuteStep("37 请求传输退出", delegate (out uds_msg r)
            {
                return UDSApi.SvcRequestTransferExit_2013(_channel, _config, out r);
            }))
            {
                return false;
            }

            // 校验参数就是镜像的 CRC32（标准 ISO-HDLC），按大端序填入；换 hex 时自动适配
            uint imageCrc = ComputeCrc32(image);
            _log("   镜像 CRC32 = 0x" + imageCrc.ToString("X8"));

            byte[] checkCommand = new byte[]
            {
                0x31, 0x01, 0x02, 0x02,
                (byte)(imageCrc >> 24), (byte)(imageCrc >> 16), (byte)(imageCrc >> 8), (byte)imageCrc
            };

            bool crcAccepted = false;
            if (!SendRaw("31 01 02 02 校验（CRC32）", _config, checkCommand, false, delegate (uds_msg resp)
            {
                // 响应格式 71 01 02 02 <routineStatusRecord>，第 5 字节 0x00 表示校验通过
                uint length = GetResponseLength(resp);
                if (length < 5)
                {
                    _log("❌ 校验响应长度 " + length + " 异常，无法读取校验结果。");
                    return;
                }

                byte result = Marshal.ReadByte(resp.links.service_id, 4);
                crcAccepted = (result == 0x00);
                if (!crcAccepted)
                {
                    _log("❌ ECU 报告镜像校验失败，结果字节 = 0x" + result.ToString("X2"));
                }
            }))
            {
                return false;
            }

            if (!crcAccepted)
            {
                _log("❌ 镜像完整性校验未通过，刷写中止。请确认 hex 文件与 ECU 期望的镜像一致。");
                return false;
            }

            _log("✅ FlashDriver 刷写流程结束。");
            return true;
        }

        /// <summary>
        /// 建立刷写所需的编程会话：保活、扩展会话、编程依赖检查、关 DTC、关通信、编程会话、安全访问、写指纹。
        /// </summary>
        /// <returns>全部步骤成功返回 true。</returns>
        private bool PrepareProgrammingSession()
        {
            if (!SendRaw("3E 00 保活", _config, new byte[] { 0x3E, 0x00 }, true)) return false;
            // 必须先进入扩展会话，否则 ECU 对 10 02 返回 NRC 0x7E（当前会话不支持该子功能）
            if (!SendRaw("10 03 扩展诊断会话", _config, new byte[] { 0x10, 0x03 }, false)) return false;
            // 31 01 02 03 与 85 02 是 10 02 的前置条件，缺失时 ECU 会回 NRC 0x22（conditionsNotCorrect）
            if (!SendRaw("31 01 02 03 编程依赖检查", _config, new byte[] { 0x31, 0x01, 0x02, 0x03 }, false)) return false;
            if (!SendRaw("85 02 关闭 DTC 设置", _config, new byte[] { 0x85, 0x02 }, true)) return false;
            if (!SendRaw("28 03 01 关闭通信", _config, new byte[] { 0x28, 0x03, 0x01 }, true)) return false;
            if (!SendRaw("10 02 编程会话", _config, new byte[] { 0x10, 0x02 }, false)) return false;

            if (!SecurityAccess()) return false;

            // 指纹：日期/版本字段由 FlashConfig.FingerprintData 提供
            return SendRaw("2E F1 84 写指纹", _config, FlashConfig.FingerprintData, false);
        }

        /// <summary>
        /// 下载一段镜像到指定地址，并用 CRC32 完成完整性校验。
        /// </summary>
        /// <param name="image">待下载的镜像数据。</param>
        /// <param name="address">目标起始地址。</param>
        /// <param name="label">日志标签，如「驱动」「应用」。</param>
        /// <returns>下载与校验都成功返回 true。</returns>
        private bool DownloadAndVerify(byte[] image, uint address, string label)
        {
            if (image == null || image.Length == 0)
            {
                _log("❌ " + label + "：镜像为空");
                return false;
            }

            int maxBlockLength;
            if (!RequestDownload(address, (uint)image.Length, out maxBlockLength)) return false;
            if (!TransferData(image, maxBlockLength)) return false;

            if (!ExecuteStep(label + " 37 请求传输退出", delegate (out uds_msg r)
            {
                return UDSApi.SvcRequestTransferExit_2013(_channel, _config, out r);
            }))
            {
                return false;
            }

            return VerifyCrc32(image, label);
        }

        /// <summary>
        /// 用 31 01 02 02 请求 ECU 校验镜像 CRC32，并解析返回的校验结果字节。
        /// </summary>
        /// <param name="image">已下载完成的镜像数据。</param>
        /// <param name="label">日志标签。</param>
        /// <returns>ECU 报告校验通过（结果字节 0x00）返回 true。</returns>
        private bool VerifyCrc32(byte[] image, string label)
        {
            uint crc = ComputeCrc32(image);
            _log("   " + label + " 镜像 CRC32 = 0x" + crc.ToString("X8"));

            byte[] command = new byte[]
            {
                0x31, 0x01, 0x02, 0x02,
                (byte)(crc >> 24), (byte)(crc >> 16), (byte)(crc >> 8), (byte)crc
            };

            bool accepted = false;
            if (!SendRaw(label + " 31 01 02 02 校验（CRC32）", _config, command, false, delegate (uds_msg resp)
            {
                uint length = GetResponseLength(resp);
                if (length < 5)
                {
                    _log("❌ " + label + " 校验响应长度 " + length + " 异常，无法读取校验结果。");
                    return;
                }

                byte result = Marshal.ReadByte(resp.links.service_id, 4);
                accepted = (result == 0x00);
                if (!accepted)
                {
                    // 同时打印我方计算值，便于判断是算法口径差异还是校验范围差异
                    _log("❌ " + label + " ECU 报告校验失败，结果字节 = 0x" + result.ToString("X2")
                        + "（我方 CRC32 = 0x" + crc.ToString("X8") + "）");
                }
            }))
            {
                return false;
            }

            return accepted;
        }

        /// <summary>
        /// 用 31 01 FF 00 擦除指定地址范围（ALFID 0x44 表示 4 字节地址 + 4 字节长度）。
        /// </summary>
        /// <param name="address">擦除起始地址。</param>
        /// <param name="length">擦除长度。</param>
        /// <returns>ECU 返回正响应返回 true。</returns>
        private bool EraseFlash(uint address, uint length)
        {
            byte[] command = new byte[]
            {
                0x31, 0x01, 0xFF, 0x00, 0x44,
                (byte)(address >> 24), (byte)(address >> 16), (byte)(address >> 8), (byte)address,
                (byte)(length >> 24), (byte)(length >> 16), (byte)(length >> 8), (byte)length
            };

            return SendRaw("31 01 FF00 擦除 0x" + address.ToString("X8") + "（" + length + " 字节）",
                _config, command, false);
        }

        /// <summary>
        /// 刷写一个应用镜像：先重新加载驱动，再擦除应用区、下载应用并校验 CRC32。
        /// </summary>
        /// <param name="driver">FlashDriver 镜像数据。</param>
        /// <param name="driverAddress">驱动在 RAM 中的加载地址（本例 0x2000DD00）。</param>
        /// <param name="app">应用镜像数据。</param>
        /// <param name="appAddress">应用镜像在 Flash 中的起始地址。</param>
        /// <param name="prepareSession">true 表示先建立编程会话与安全访问；多文件连续刷写时，第二个及后续文件应传 false 以沿用现有会话。</param>
        /// <param name="loadDriver">true 表示先下载 FlashDriver 到 RAM 并校验；后续文件可传 false 复用 RAM 中已加载的驱动。</param>
        /// <returns>全部步骤成功返回 true。</returns>
        /// <remarks>
        /// 首个应用前加载驱动；后续应用默认跳过加载，复用 RAM 中已存在的驱动（掉电消失，不擦除）。
        /// </remarks>
        public bool FlashApplication(byte[] driver, uint driverAddress, byte[] app, uint appAddress, bool prepareSession, bool loadDriver)
        {
            if (app == null || app.Length == 0)
            {
                _log("❌ 应用镜像为空，无法刷写。");
                return false;
            }

            // 多文件连续刷写时，后续文件沿用当前编程会话，避免重发 10 03 使 ECU 退出编程会话
            if (prepareSession)
            {
                if (!PrepareProgrammingSession()) return false;
            }
            else
            {
                _log("   沿用当前编程会话，跳过会话建立");
            }

            if (loadDriver)
            {
                _log("--- 加载 FlashDriver（地址 0x" + driverAddress.ToString("X8") + "）---");
                if (!DownloadAndVerify(driver, driverAddress, "驱动")) return false;
            }
            else
            {
                _log("   沿用 RAM 中已加载的 FlashDriver，跳过驱动下载");
            }

            _log("--- 刷写应用（地址 0x" + appAddress.ToString("X8") + "，"
                + app.Length + " 字节）---");
            if (!EraseFlash(appAddress, (uint)app.Length)) return false;
            if (!DownloadAndVerify(app, appAddress, "应用")) return false;

            _log("✅ 应用刷写完成：地址 0x" + appAddress.ToString("X8") + "，长度 " + app.Length + " 字节");
            return true;
        }

        /// <summary>
        /// 刷写完成后的收尾：执行 31 01 FF 01 完成例程、发送 3E 80 保活，最后用 11 01 复位 ECU。
        /// </summary>
        /// <returns>完成例程成功返回 true；复位按响应可选处理，不会因 ECU 立即重启而判失败。</returns>
        /// <remarks>
        /// 依据成功抓包 C:\ok.trc：C003 校验通过后依次发送 31 01 FF 01（完成例程）、3E 80（保活）、11 01（复位），
        /// ECU 复位后开始输出 0x421 周期报文，说明新固件已生效。缺少 11 01 时 ECU 停留在编程会话，应用不会运行。
        /// </remarks>
        public bool FinishFlashing()
        {
            // 完成例程：ECU 会先回 7F 31 78 挂起，再回 71 01 FF 01 00
            if (!SendRaw("31 01 FF 01 刷写完成例程", _config, new byte[] { 0x31, 0x01, 0xFF, 0x01 }, false))
            {
                return false;
            }

            // 复位前保活，确认会话仍然有效
            SendRaw("3E 80 保活", _config, new byte[] { 0x3E, 0x80 }, true);

            // ECU 硬复位：成功后 ECU 立即重启，可能来不及回 51 01，故按响应可选处理
            SendRaw("11 01 ECU 复位", _config, new byte[] { 0x11, 0x01 }, true);

            _log("✅ 已发送 ECU 复位，等待 ECU 重启运行新固件。");
            return true;
        }
    }

    /// <summary>
    /// 对接供应商 seed-to-key DLL（GAC_LCM_HASCOVISION_SA.dll，32 位 native 库）。
    /// </summary>
    /// <remarks>
    /// 该 DLL 为 32 位 PE32 模块，调用方进程必须以 x86 运行，否则会抛 BadImageFormatException。
    /// </remarks>
    internal static class SecurityDll
    {
        /// <summary>
        /// DLL 完整路径。DllImport 的目标必须是编译期常量，路径变动后需重新编译。
        /// </summary>
        private const string DllPath = @"C:\SourceCode\Data\GAC_LCM_HASCOVISION_SA.dll";

        /// <summary>
        /// 由种子计算安全访问密钥（供应商原型 GenerateKeyEx）。
        /// </summary>
        /// <param name="ipSeedArray">ECU 在 27 01 响应中返回的种子字节。</param>
        /// <param name="iSeedArraySize">种子的字节数。</param>
        /// <param name="iSecurityLevel">安全等级，通常为 0x01。</param>
        /// <param name="ipVariant">变体字符串（ANSI），无变体时传 null。</param>
        /// <param name="iopKeyArray">输出缓冲，用于接收密钥。</param>
        /// <param name="iMaxKeyArraySize">输出缓冲的字节数。</param>
        /// <param name="oSize">输出：DLL 实际写入的密钥字节数。</param>
        /// <returns>DLL 返回值，0 表示成功。</returns>
        [DllImport(DllPath, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        internal static extern uint GenerateKeyEx(
            byte[] ipSeedArray,
            uint iSeedArraySize,
            uint iSecurityLevel,
            string ipVariant,
            byte[] iopKeyArray,
            uint iMaxKeyArraySize,
            out uint oSize);

        /// <summary>
        /// 调用 <see cref="GenerateKeyEx"/> 计算密钥，并把结果裁剪为 DLL 返回的实际长度。
        /// </summary>
        /// <param name="seed">ECU 返回的种子字节。</param>
        /// <param name="securityLevel">安全等级。</param>
        /// <returns>计算出的密钥字节数组，长度由 DLL 决定（常见为 8 字节）。</returns>
        /// <exception cref="InvalidOperationException">DLL 返回非 0，或返回的密钥长度非法。</exception>
        internal static byte[] ComputeKey(byte[] seed, byte securityLevel)
        {
            // 预留足够大的缓冲：不同变体的密钥长度可能不同，256 字节足以覆盖常见情况
            byte[] buffer = new byte[256];
            uint written;
            uint rc = GenerateKeyEx(seed, (uint)seed.Length, securityLevel, null, buffer, (uint)buffer.Length, out written);

            if (rc != 0)
            {
                throw new InvalidOperationException("GenerateKeyEx 返回非 0：" + rc);
            }
            if (written == 0 || written > buffer.Length)
            {
                throw new InvalidOperationException("GenerateKeyEx 返回的密钥长度异常：" + written);
            }

            byte[] key = new byte[written];
            Array.Copy(buffer, key, (int)written);
            return key;
        }
    }
}