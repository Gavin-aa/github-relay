// GitHub Relay · 图形控制台
// 编译：powershell -ExecutionPolicy Bypass -File gui\build.ps1
// 依赖：只有 Windows 自带的 .NET Framework 4.x（csc.exe），无第三方库。
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Principal;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace GitHubAccel
{
    class ActRes
    {
        public bool Ok;
        public string Text = "";
        public ActRes(bool ok, string text) { Ok = ok; Text = text; }
    }

    class Snap
    {
        public bool Running;
        public int Pid;
        public bool Tcp443;
        public bool Udp53;
        public string Dns = "";
        public int CertDays = -1;
        public string Autostart = "";
        public int Ok, Bad;
        public string Pref = "-";
        public long LogKB;
    }

    static class Core
    {
        // exe 放在仓库目录里就用 exe 所在目录；放到桌面则回落到安装目录。
        public static string Root = @"D:\thinking\dsh\github-relay";

        public static void InitRoot()
        {
            string exeDir = AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\');
            if (File.Exists(Path.Combine(exeDir, "relay.mjs"))) Root = exeDir;
        }

        public static bool IsAdmin()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { return false; }
        }

        // 静默运行外部命令并取回输出。netstat / schtasks / powershell 都走这里。
        public static string RunHidden(string file, string args, int timeoutMs, out int exitCode)
        {
            exitCode = -1;
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(file, args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                psi.WorkingDirectory = Root;
                using (Process p = Process.Start(psi))
                {
                    Task<string> errTask = p.StandardError.ReadToEndAsync();
                    string o = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } return o; }
                    exitCode = p.ExitCode;
                    return o + errTask.Result;
                }
            }
            catch (Exception ex) { return ex.Message; }
        }

        public struct Listener { public string Proto; public int Port; public int Pid; }

        // 为什么用 netstat 而不是 Get-NetTCPConnection：后者在子进程里偶发返回空，
        // 会把「正在运行」误判成「已停止」（这次真的踩过）。netstat 钝，但稳。
        public static List<Listener> Listeners()
        {
            List<Listener> list = new List<Listener>();
            int code;
            string outp = RunHidden("netstat", "-ano", 8000, out code);
            foreach (string raw in outp.Split('\n'))
            {
                string line = raw.Trim();
                if (line.Length == 0) continue;
                string[] p = line.Split(new char[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (p.Length < 4) continue;
                string proto = p[0].ToUpperInvariant();
                if (proto != "TCP" && proto != "UDP") continue;
                int colon = p[1].LastIndexOf(':');
                if (colon < 0) continue;
                int port;
                if (!int.TryParse(p[1].Substring(colon + 1), out port)) continue;
                int pid;
                if (proto == "TCP")
                {
                    if (p.Length < 5) continue;
                    if (p[3].ToUpperInvariant() != "LISTENING") continue;
                    if (!int.TryParse(p[4], out pid)) continue;
                }
                else
                {
                    if (!int.TryParse(p[3], out pid)) continue;
                }
                list.Add(new Listener { Proto = proto, Port = port, Pid = pid });
            }
            return list;
        }

        public static List<int> RelayPids(List<Listener> ls)
        {
            SortedSet<int> s = new SortedSet<int>();
            foreach (Listener l in ls) if (l.Port == 443 || l.Port == 53) s.Add(l.Pid);
            return new List<int>(s);
        }

        public static bool Has(List<Listener> ls, string proto, int port)
        {
            foreach (Listener l in ls) if (l.Proto == proto && l.Port == port) return true;
            return false;
        }

        public static Snap Snapshot()
        {
            Snap s = new Snap();
            List<Listener> ls = Listeners();
            List<int> pids = RelayPids(ls);
            s.Running = pids.Count > 0;
            s.Pid = pids.Count > 0 ? pids[0] : 0;
            s.Tcp443 = Has(ls, "TCP", 443);
            s.Udp53 = Has(ls, "UDP", 53);
            s.Dns = DnsNow();
            s.CertDays = CertDays();
            s.Autostart = AutostartState();
            LogStats(out s.Ok, out s.Bad, out s.Pref, out s.LogKB);
            return s;
        }

        // 默认路由所在的物理网卡（跳过 VM/WSL 虚拟网卡）
        public static NetworkInterface PrimaryIface()
        {
            try
            {
                foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (ni.OperationalStatus != OperationalStatus.Up) continue;
                    if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                    if (ni.GetIPProperties().GatewayAddresses.Count == 0) continue;
                    return ni;
                }
            }
            catch { }
            return null;
        }

        public static string DnsNow()
        {
            try
            {
                NetworkInterface ni = PrimaryIface();
                if (ni == null) return "";
                List<string> a = new List<string>();
                foreach (IPAddress ip in ni.GetIPProperties().DnsAddresses)
                    if (ip.AddressFamily == AddressFamily.InterNetwork) a.Add(ip.ToString());
                return string.Join(", ", a.ToArray());
            }
            catch { return ""; }
        }

        public static int CertDays()
        {
            try
            {
                X509Store store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                try
                {
                    foreach (X509Certificate2 c in store.Certificates)
                        if (c.Subject.IndexOf("DSH Relay Local CA", StringComparison.OrdinalIgnoreCase) >= 0)
                            return (int)(c.NotAfter - DateTime.Now).TotalDays;
                }
                finally { store.Close(); }
            }
            catch { }
            return -1;
        }

        public static string AutostartState()
        {
            int code;
            RunHidden("schtasks.exe", "/query /tn GitHubAccel-Autostart", 6000, out code);
            return code == 0 ? "已启用" : "未启用";
        }

        public static string ReadTail(string path, int maxBytes)
        {
            try
            {
                using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    long len = fs.Length;
                    long start = Math.Max(0, len - maxBytes);
                    fs.Seek(start, SeekOrigin.Begin);
                    byte[] buf = new byte[len - start];
                    int read = 0;
                    while (read < buf.Length)
                    {
                        int n = fs.Read(buf, read, buf.Length - read);
                        if (n <= 0) break;
                        read += n;
                    }
                    return Encoding.UTF8.GetString(buf, 0, read);
                }
            }
            catch { return ""; }
        }

        // 与 relayctl 的 Show-Status 同口径：尾部日志里数 'relay github.com' 成功、'drop ' 失败
        public static void LogStats(out int ok, out int bad, out string pref, out long kb)
        {
            ok = 0; bad = 0; pref = "-"; kb = 0;
            string path = Path.Combine(Root, "relay.log");
            if (!File.Exists(path)) return;
            try { kb = new FileInfo(path).Length / 1024; } catch { }
            string tail = ReadTail(path, 400 * 1024);
            string[] all = tail.Replace("\r", "").Split('\n');
            int start = Math.Max(0, all.Length - 4000);
            int okc = 0, badc = 0;
            string lastPref = "-";
            for (int i = start; i < all.Length; i++)
            {
                string l = all[i];
                if (l.IndexOf("relay github.com", StringComparison.Ordinal) >= 0)
                {
                    okc++;
                    int k = l.IndexOf("relay github.com -> ", StringComparison.Ordinal);
                    if (k >= 0) lastPref = l.Substring(k + "relay github.com -> ".Length).Trim();
                }
                if (l.IndexOf("drop ", StringComparison.Ordinal) >= 0) badc++;
            }
            ok = okc; bad = badc; pref = lastPref;
        }

        // ---- 动作 ----

        // 改 DNS：沿用 relayctl 里验证过的 Set-DnsClientServerAddress（PS 5.1 / Win11 都有）。
        // 用 -EncodedCommand 传参，避开层层引号转义。
        public static string SetDns(string[] servers)
        {
            NetworkInterface ni = PrimaryIface();
            if (ni == null) return " 找不到默认网卡，DNS 未改。";
            string arr = string.Join(", ", servers.Select(x => "'" + x + "'").ToArray());
            string ps = "Set-DnsClientServerAddress -InterfaceAlias '" + ni.Name.Replace("'", "''") +
                        "' -ServerAddresses @(" + arr + ") -ErrorAction Stop; Clear-DnsClientCache";
            string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes(ps));
            int code;
            RunHidden("powershell.exe", "-NoProfile -ExecutionPolicy Bypass -EncodedCommand " + enc, 25000, out code);
            return code == 0 ? " 系统 DNS 已设为 " + string.Join(", ", servers) + "。" : " 改 DNS 失败（需要管理员权限）。";
        }

        public static ActRes StartRelay()
        {
            List<int> pids = RelayPids(Listeners());
            if (pids.Count > 0) return new ActRes(true, "已在运行（pid " + string.Join(",", pids.Select(x => x.ToString()).ToArray()) + "），无需启动。");
            string vbs = Path.Combine(Root, "run-relay-hidden.vbs");
            try
            {
                ProcessStartInfo psi;
                if (File.Exists(vbs))
                {
                    psi = new ProcessStartInfo("wscript.exe", "//nologo \"" + vbs + "\"");
                }
                else
                {
                    psi = new ProcessStartInfo(@"C:\Program Files\nodejs\node.exe", "relay.mjs");
                }
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.WorkingDirectory = Root;
                Process.Start(psi);
            }
            catch (Exception ex) { return new ActRes(false, "启动失败：" + ex.Message); }

            bool up = false;
            for (int i = 0; i < 60; i++)
            {
                Thread.Sleep(500);
                if (Has(Listeners(), "TCP", 443)) { up = true; break; }
            }
            if (!up) return new ActRes(false, "启动失败：30 秒内 443 未监听，请查看运行日志。");
            List<int> after = RelayPids(Listeners());
            string dns = SetDns(new string[] { "127.0.0.1", "223.5.5.5" });
            return new ActRes(true, "服务已启动（pid " + string.Join(",", after.Select(x => x.ToString()).ToArray()) + "）。" + dns);
        }

        public static ActRes StopRelay()
        {
            List<int> pids = RelayPids(Listeners());
            if (pids.Count == 0) return new ActRes(true, "本来就没在运行。");
            foreach (int pid in pids)
            {
                try { Process.GetProcessById(pid).Kill(); } catch (Exception) { }
            }
            for (int i = 0; i < 24; i++)
            {
                Thread.Sleep(500);
                if (RelayPids(Listeners()).Count == 0) break;
            }
            List<int> left = RelayPids(Listeners());
            if (left.Count > 0)
            {
                string hint = IsAdmin() ? "" : " 需要管理员权限。";
                return new ActRes(false, "停止失败：进程 " + string.Join(",", left.Select(x => x.ToString()).ToArray()) + " 仍占用 443/53。" + hint);
            }
            string dns = SetDns(new string[] { "223.5.5.5", "119.29.29.29" });
            return new ActRes(true, "已停止。" + dns);
        }

        // 连通自检：跟 relayctl 的菜单 6 一样走真实请求，逐条回调给界面。
        public static void SelfTest(Action<string> report)
        {
            try
            {
                IPAddress[] addrs = Dns.GetHostAddresses("github.com");
                bool loop = addrs.Any(a => a.AddressFamily == AddressFamily.InterNetwork && a.ToString().StartsWith("127."));
                string first = addrs.Length > 0 ? addrs[0].ToString() : "(无)";
                report(string.Format("{0,-26} {1}", "DNS 解析 github.com", loop ? "通过 → " + first : "失败 → " + first));
            }
            catch (Exception ex)
            {
                report(string.Format("{0,-26} 失败：{1}", "DNS 解析 github.com", ex.Message));
            }

            try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; }
            catch { try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; } catch { } }

            HttpClientHandler handler = new HttpClientHandler();
            handler.UseProxy = false; // 中继是透明 DNS 劫持，不走代理
            handler.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            using (HttpClient http = new HttpClient(handler))
            {
                http.Timeout = TimeSpan.FromSeconds(30);
                string[,] targets = new string[,] {
                    { "github.com", "https://github.com/" },
                    { "api.github.com", "https://api.github.com/rate_limit" },
                    { "raw.githubusercontent.com", "https://raw.githubusercontent.com/git/git/master/README.md" },
                    { "codeload.github.com", "https://codeload.github.com/git/git/tar.gz/refs/tags/v2.43.0" }
                };
                for (int i = 0; i < targets.GetLength(0); i++)
                {
                    string name = targets[i, 0], url = targets[i, 1];
                    Stopwatch sw = Stopwatch.StartNew();
                    try
                    {
                        using (HttpRequestMessage req = new HttpRequestMessage(HttpMethod.Get, url))
                        using (HttpResponseMessage resp = http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead).Result)
                        {
                            sw.Stop();
                            int c = (int)resp.StatusCode;
                            report(string.Format("{0,-26} {1}   HTTP {2}   {3:F2}s", name, c == 200 ? "通过" : "异常", c, sw.Elapsed.TotalSeconds));
                        }
                    }
                    catch (Exception ex)
                    {
                        sw.Stop();
                        string msg = ex.InnerException != null ? ex.InnerException.Message : ex.Message;
                        report(string.Format("{0,-26} 失败   {1:F1}s   {2}", name, sw.Elapsed.TotalSeconds, msg));
                    }
                }
            }
        }
    }

    public class MainForm : Form
    {
        readonly Label lblState = new Label();
        readonly Label lblPorts = new Label();
        readonly Label lblCert = new Label();
        readonly Label lblDns = new Label();
        readonly Label lblAuto = new Label();
        readonly Label lblRecent = new Label();
        readonly Label lblLogSize = new Label();
        readonly Label lblBanner = new Label();
        readonly Label lblFoot = new Label();
        readonly Button btnStart = new Button();
        readonly Button btnStop = new Button();
        readonly Button btnRestart = new Button();
        readonly Button btnTest = new Button();
        readonly Button btnRefresh = new Button();
        readonly Button btnOpenDir = new Button();
        readonly Button btnElevate = new Button();
        readonly TabControl tabs = new TabControl();
        readonly TextBox txtLog = new TextBox();
        readonly TextBox txtTest = new TextBox();
        readonly CheckBox chkAuto = new CheckBox();
        readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        readonly Font fBig = new Font("Microsoft YaHei UI", 20f, FontStyle.Bold);
        readonly Font fMono = new Font("Consolas", 9.5f);
        readonly bool admin = Core.IsAdmin();

        bool busy;
        bool refreshing;
        Snap last;
        long lastLogLen = -1;

        public MainForm()
        {
            Text = "GitHub Relay";
            ClientSize = new Size(1000, 700);
            MinimumSize = new Size(880, 560);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft YaHei UI", 9.5f);
            BackColor = Color.FromArgb(250, 250, 250);

            lblState.AutoSize = true;
            lblState.Font = fBig;
            lblState.Location = new Point(16, 10);
            lblState.Text = "…";

            int rx = 520;
            lblPorts.AutoSize = true; lblPorts.Location = new Point(18, 68);
            lblCert.AutoSize = true; lblCert.Location = new Point(rx, 68);
            lblDns.AutoSize = true; lblDns.Location = new Point(18, 94);
            lblAuto.AutoSize = true; lblAuto.Location = new Point(rx, 94);
            lblRecent.AutoSize = true; lblRecent.Location = new Point(18, 120);
            lblLogSize.AutoSize = true; lblLogSize.Location = new Point(rx, 120);

            lblBanner.AutoSize = false;
            lblBanner.Location = new Point(18, 148);
            lblBanner.Size = new Size(960, 20);
            lblBanner.ForeColor = Color.FromArgb(160, 110, 0);
            lblBanner.Text = "当前不是管理员：可以看状态、跑自检；启动/停止/重启需要管理员权限。";
            lblBanner.Visible = !admin;

            StyleButton(btnStart, "启动服务", 18, 176, 104);
            StyleButton(btnStop, "停止服务", 128, 176, 104);
            StyleButton(btnRestart, "重启服务", 238, 176, 104);
            StyleButton(btnTest, "连通自检", 366, 176, 104);
            StyleButton(btnRefresh, "刷新", 476, 176, 76);
            StyleButton(btnOpenDir, "打开安装目录", 558, 176, 120);
            StyleButton(btnElevate, "以管理员身份重启", 704, 176, 150);
            btnElevate.BackColor = Color.FromArgb(255, 244, 214);
            btnElevate.Visible = !admin;

            btnStart.Click += delegate { RunAction("启动服务", delegate { return Core.StartRelay(); }); };
            btnStop.Click += delegate { RunAction("停止服务", delegate { return Core.StopRelay(); }); };
            btnRestart.Click += delegate
            {
                RunAction("重启服务", delegate
                {
                    ActRes a = Core.StopRelay();
                    if (!a.Ok) return new ActRes(false, "重启中止：" + a.Text);
                    return Core.StartRelay();
                });
            };
            btnTest.Click += BtnTest_Click;
            btnRefresh.Click += delegate { if (!busy) RefreshNow(); };
            btnOpenDir.Click += delegate { try { Process.Start("explorer.exe", Core.Root); } catch { } };
            btnElevate.Click += BtnElevate_Click;

            tabs.Location = new Point(18, 224);
            tabs.Size = new Size(964, 440);
            tabs.Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;

            TabPage tpLog = new TabPage("运行日志");
            tpLog.BackColor = Color.White;
            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.Dock = DockStyle.Fill;
            txtLog.Font = fMono;
            txtLog.ScrollBars = ScrollBars.Both;
            txtLog.WordWrap = false;
            txtLog.BackColor = Color.White;
            txtLog.BorderStyle = BorderStyle.None;
            chkAuto.Text = "自动跟随（每 2 秒检查新日志）";
            chkAuto.Checked = true;
            chkAuto.Dock = DockStyle.Top;
            chkAuto.Height = 28;
            tpLog.Controls.Add(txtLog);
            tpLog.Controls.Add(chkAuto);

            TabPage tpTest = new TabPage("自检与消息");
            tpTest.BackColor = Color.White;
            txtTest.Multiline = true;
            txtTest.ReadOnly = true;
            txtTest.Dock = DockStyle.Fill;
            txtTest.Font = fMono;
            txtTest.ScrollBars = ScrollBars.Vertical;
            txtTest.BackColor = Color.White;
            txtTest.BorderStyle = BorderStyle.None;
            tpTest.Controls.Add(txtTest);

            tabs.TabPages.Add(tpLog);
            tabs.TabPages.Add(tpTest);

            lblFoot.AutoSize = true;
            lblFoot.Location = new Point(18, 676);
            lblFoot.ForeColor = Color.DimGray;
            lblFoot.Anchor = AnchorStyles.Bottom | AnchorStyles.Left;
            lblFoot.Text = "";

            Controls.AddRange(new Control[] { lblState, lblPorts, lblCert, lblDns, lblAuto, lblRecent, lblLogSize,
                lblBanner, btnStart, btnStop, btnRestart, btnTest, btnRefresh, btnOpenDir, btnElevate, tabs, lblFoot });

            timer.Interval = 1000;
            timer.Tick += Timer_Tick;
            Shown += delegate { timer.Start(); RefreshNow(); LoadLogTail(true); };
            FormClosing += delegate { timer.Stop(); };
        }

        void StyleButton(Button b, string text, int x, int y, int w)
        {
            b.Text = text;
            b.Location = new Point(x, y);
            b.Size = new Size(w, 34);
            b.UseVisualStyleBackColor = true;
            b.FlatStyle = FlatStyle.System;
        }

        void Timer_Tick(object sender, EventArgs e) { if (!busy) RefreshNow(); }

        void RefreshNow()
        {
            if (refreshing) return;
            refreshing = true;
            Task.Run((Func<Snap>)(() => Core.Snapshot())).ContinueWith(t =>
            {
                Snap s = t.IsFaulted ? null : t.Result;
                try
                {
                    BeginInvoke((Action)(delegate
                    {
                        refreshing = false;
                        if (s != null) Apply(s);
                        if (chkAuto.Checked) LoadLogTail(false);
                    }));
                }
                catch (Exception) { refreshing = false; }
            });
        }

        void Apply(Snap s)
        {
            last = s;
            lblState.Text = s.Running ? "● 运行中" : "○ 已停止";
            lblState.ForeColor = s.Running ? Color.FromArgb(0, 128, 70) : Color.FromArgb(180, 40, 40);
            lblPorts.Text = "端口   443 " + (s.Tcp443 ? "✓" : "✗") + "     53 " + (s.Udp53 ? "✓" : "✗") +
                            (s.Running && s.Pid > 0 ? "     PID " + s.Pid : "");
            if (s.CertDays < 0) { lblCert.Text = "证书   未安装（raw 不可用）"; lblCert.ForeColor = Color.FromArgb(180, 40, 40); }
            else if (s.CertDays < 30) { lblCert.Text = "证书   本地 CA · 剩余 " + s.CertDays + " 天（快到期）"; lblCert.ForeColor = Color.FromArgb(160, 110, 0); }
            else { lblCert.Text = "证书   本地 CA · 剩余 " + s.CertDays + " 天"; lblCert.ForeColor = SystemColors.ControlText; }
            lblDns.Text = "DNS    " + (s.Dns.Length > 0 ? s.Dns : "（读不到）");
            lblAuto.Text = "自启    " + s.Autostart;
            lblRecent.Text = "近期   成功 " + s.Ok + " 次 / 失败 " + s.Bad + " 次     首选 " + s.Pref;
            lblLogSize.Text = "日志   " + s.LogKB + " KB";
            lblFoot.Text = "管理员：" + (admin ? "是" : "否（只能查看和自检）") + "     ·     刷新于 " + DateTime.Now.ToString("HH:mm:ss");
            UpdateButtons();
        }

        void UpdateButtons()
        {
            bool run = last != null && last.Running;
            btnStart.Enabled = !busy && !run;
            btnStop.Enabled = !busy && run;
            btnRestart.Enabled = !busy && run;
            btnTest.Enabled = !busy;
            btnRefresh.Enabled = !busy;
        }

        void AppendTest(string line)
        {
            txtTest.AppendText(line + "\r\n");
        }

        async void RunAction(string label, Func<ActRes> work)
        {
            if (busy) return;
            busy = true;
            UpdateButtons();
            tabs.SelectedIndex = 1;
            AppendTest("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + label + " …");
            try
            {
                ActRes r = await Task.Run(work);
                AppendTest("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + r.Text);
            }
            catch (Exception ex) { AppendTest("出错：" + ex.Message); }
            busy = false;
            UpdateButtons();
            RefreshNow();
        }

        async void BtnTest_Click(object sender, EventArgs e)
        {
            if (busy) return;
            busy = true;
            UpdateButtons();
            tabs.SelectedIndex = 1;
            txtTest.Clear();
            AppendTest("开始连通自检 …（最多约 30 秒） " + DateTime.Now.ToString("HH:mm:ss"));
            AppendTest("");
            try
            {
                await Task.Run(delegate
                {
                    Core.SelfTest(delegate(string line)
                    {
                        try { BeginInvoke((Action)(delegate { AppendTest(line); })); } catch { }
                    });
                });
                AppendTest("");
                AppendTest("自检结束 " + DateTime.Now.ToString("HH:mm:ss"));
            }
            catch (Exception ex) { AppendTest("自检出错：" + ex.Message); }
            busy = false;
            UpdateButtons();
            RefreshNow();
        }

        void BtnElevate_Click(object sender, EventArgs e)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath);
                psi.UseShellExecute = true;
                psi.Verb = "runas";
                Process.Start(psi);
                timer.Stop();
                Close();
            }
            catch (System.ComponentModel.Win32Exception) { /* 用户点了「否」 */ }
            catch (Exception ex) { MessageBox.Show(this, ex.Message, "提权失败"); }
        }

        // 新日志由 log.mjs 直接写北京时间；这里只负责把升级前的旧行（[2026-12-15T06:41:09.317Z] = UTC）也换过来显示。
        static readonly Regex IsoUtcStamp = new Regex(@"^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3})Z\]", RegexOptions.Compiled);

        static string ToBeijing(string line)
        {
            Match m = IsoUtcStamp.Match(line);
            if (!m.Success) return line;
            DateTime utc;
            if (!DateTime.TryParseExact(m.Groups[1].Value, "yyyy-MM-dd'T'HH:mm:ss.fff", CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out utc)) return line;
            return "[" + utc.AddHours(8).ToString("yyyy-MM-dd HH:mm:ss.fff") + "]" + line.Substring(m.Length);
        }

        void LoadLogTail(bool force)
        {
            string path = Path.Combine(Core.Root, "relay.log");
            if (!File.Exists(path)) { txtLog.Text = "（还没有日志）"; return; }
            long len;
            try { len = new FileInfo(path).Length; } catch { return; }
            if (!force && len == lastLogLen) return;
            lastLogLen = len;
            string tail = Core.ReadTail(path, 200 * 1024);
            string[] lines = tail.Replace("\r", "").Split('\n');
            for (int i = 0; i < lines.Length; i++) lines[i] = ToBeijing(lines[i]);
            int start = Math.Max(0, lines.Length - 200);
            txtLog.Text = string.Join("\r\n", lines.Skip(start).ToArray());
            txtLog.SelectionStart = txtLog.TextLength;
            txtLog.ScrollToCaret();
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Core.InitRoot();
            bool noElevate = args.Any(a => a == "--no-elevate");
            if (!Core.IsAdmin() && !noElevate)
            {
                try
                {
                    ProcessStartInfo psi = new ProcessStartInfo(Application.ExecutablePath);
                    psi.UseShellExecute = true;
                    psi.Verb = "runas";
                    Process.Start(psi);
                    return;
                }
                catch (System.ComponentModel.Win32Exception) { /* 用户点了「否」：继续以普通权限开窗口 */ }
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }
}
