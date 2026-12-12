// Northstar Mission Academy launcher (Northstar Mission Academy.exe).
// December 11, 2026: source recovered. The earlier exe had no source in the repo; this file was rewritten from that exe's
// IL (read with a reflection-only dump, never run) so its behaviour stays the same, with the plain folder names
// Owner asked for (Start_Here.html, App, My_Work instead of 00_START_HERE.html, 07_App, 06_My_Work).
// Build: _authoring\tools\launcher\build-launcher.ps1 (uses the C# compiler that ships with Windows' .NET Framework 4).
//
// What it does, in order:
//  1. Finds the course folder: the exe's own folder, then the path saved in %LOCALAPPDATA%\NorthstarMissionAcademy\
//     course-location.txt, then "Cybersecurity Engineering - Mission Academy" (or any child folder) under the Desktop and
//     Downloads, then asks with a folder picker. A course folder holds Start_Here.html, App\app.js and My_Work.
//  2. Finds the browser: the one Windows opens .html files with, when that is Edge or Chrome, so the exe and a double-click
//     on Start_Here.html use the same browser and the same saved progress (December 12, 2026, Owner's choice). Otherwise
//     Microsoft Edge, then Google Chrome (App Paths registry key, then the standard install folders).
//  3. Writes App\Local\pc-readiness.json and pc-readiness.js: RAM, CPU threads, virtualization reported by firmware, free
//     space on the course drive, and which lab tools look installed (uninstall registrations, PATH and standard folders;
//     nothing is run). The app's PC & lab setup page reads it.
//  4. Opens Start_Here.html in the browser's app window.
// Arguments: --check (exit 0 if course and browser are found, 2 no course, 3 no browser; no window),
//            --scan-only (write the readiness report only; exit 0, or 4 if it could not be written).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

static class CourseLayout {
  public const string StartPage = "Start_Here.html";
  public const string AppFolder = "App";
  public const string AppMarker = "app.js";
  public const string WorkFolder = "My_Work";
  public const string CourseFolderName = "Cybersecurity Engineering - Mission Academy";
}

static class NorthstarLauncher {
  static readonly string Executable = System.Reflection.Assembly.GetExecutingAssembly().Location;
  static readonly string SettingsFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NorthstarMissionAcademy");
  static readonly string SettingsFile = Path.Combine(SettingsFolder, "course-location.txt");
  const string Title = "Northstar Mission Academy";

  static bool IsCourse(string path) {
    try {
      return !string.IsNullOrWhiteSpace(path)
        && File.Exists(Path.Combine(path, CourseLayout.StartPage))
        && File.Exists(Path.Combine(path, CourseLayout.AppFolder, CourseLayout.AppMarker))
        && Directory.Exists(Path.Combine(path, CourseLayout.WorkFolder));
    } catch { return false; }
  }

  static string FindCourse(bool allowDialog) {
    string here = Path.GetDirectoryName(Executable);
    if (IsCourse(here)) return Path.GetFullPath(here);
    try {
      if (File.Exists(SettingsFile)) {
        string saved = File.ReadAllText(SettingsFile).Trim();
        if (IsCourse(saved)) return Path.GetFullPath(saved);
      }
    } catch { }
    var places = new List<string> {
      here,
      Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
      Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
    };
    foreach (string place in places) {
      try {
        string named = Path.Combine(place, CourseLayout.CourseFolderName);
        if (IsCourse(named)) return Path.GetFullPath(named);
        foreach (string child in Directory.GetDirectories(place))
          if (IsCourse(child)) return Path.GetFullPath(child);
      } catch { }
    }
    if (!allowDialog) return null;
    using (var dialog = new FolderBrowserDialog()) {
      dialog.Description = "Choose the Mission Academy course folder (the one that holds Start_Here.html, App and My_Work). The launcher will remember it.";
      dialog.ShowNewFolderButton = false;
      while (dialog.ShowDialog() == DialogResult.OK) {
        if (IsCourse(dialog.SelectedPath)) return Path.GetFullPath(dialog.SelectedPath);
        MessageBox.Show("That folder does not contain the academy. Select the main course folder, not a mission or work folder.", Title, MessageBoxButtons.OK, MessageBoxIcon.Asterisk);
      }
    }
    return null;
  }

  // The browser Windows opens .html files with (what a double-click on Start_Here.html uses), if it is Edge or Chrome.
  static string DefaultHtmlBrowser() {
    string progId = null, command = null;
    try {
      using (RegistryKey key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.html\UserChoice"))
        if (key != null) progId = key.GetValue("ProgId") as string;
    } catch { }
    try {
      if (string.IsNullOrEmpty(progId))
        using (RegistryKey key = Registry.ClassesRoot.OpenSubKey(".html"))
          if (key != null) progId = key.GetValue(null) as string;
      if (string.IsNullOrEmpty(progId)) return null;
      using (RegistryKey key = Registry.ClassesRoot.OpenSubKey(progId + @"\shell\open\command"))
        if (key != null) command = key.GetValue(null) as string;
    } catch { }
    if (string.IsNullOrEmpty(command)) return null;
    command = command.Trim();
    string path = command.StartsWith("\"") ? command.Substring(1).Split('"')[0] : command.Split(' ')[0];
    try {
      string name = Path.GetFileName(path).ToLowerInvariant();
      if ((name == "msedge.exe" || name == "chrome.exe") && File.Exists(path)) return path;
    } catch { }
    return null;
  }

  static string FindBrowser() {
    string preferred = DefaultHtmlBrowser();
    if (preferred != null) return preferred;
    foreach (string exe in new[] { "msedge.exe", "chrome.exe" }) {
      foreach (RegistryKey root in new[] { Registry.CurrentUser, Registry.LocalMachine }) {
        try {
          using (RegistryKey key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\" + exe)) {
            string path = key != null ? key.GetValue(null) as string : null;
            if (path != null && File.Exists(path)) return path;
          }
        } catch { }
      }
      foreach (string folder in new[] {
          Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
          Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
          Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) }) {
        string candidate = Path.Combine(folder, exe == "msedge.exe" ? @"Microsoft\Edge\Application\msedge.exe" : @"Google\Chrome\Application\chrome.exe");
        if (File.Exists(candidate)) return candidate;
      }
    }
    return null;
  }

  [STAThread]
  static int Main(string[] args) {
    bool check = args.Length > 0 && args[0] == "--check";
    bool scanOnly = args.Length > 0 && args[0] == "--scan-only";
    try {
      string course = FindCourse(!check && !scanOnly);
      if (course == null) return 2;
      if (scanOnly) return LabReadiness.Write(course) ? 0 : 4;
      string browser = FindBrowser();
      if (check) return browser != null ? 0 : 3;
      if (browser == null) {
        MessageBox.Show("Install Microsoft Edge or Google Chrome, then open the launcher again. The course uses their local-folder editing support.", Title, MessageBoxButtons.OK, MessageBoxIcon.Asterisk);
        return 3;
      }
      try { Directory.CreateDirectory(SettingsFolder); File.WriteAllText(SettingsFile, course); } catch { }
      if (!LabReadiness.Write(course))
        MessageBox.Show("The course will open, but its PC-check report could not be refreshed. Check that the course folder is writable, then reopen the launcher. Any earlier report is dated in Lab setup.", Title, MessageBoxButtons.OK, MessageBoxIcon.Asterisk);
      string url = new Uri(Path.Combine(course, CourseLayout.StartPage)).AbsoluteUri;
      var start = new ProcessStartInfo(browser, "--app=\"" + url + "\"") { WorkingDirectory = course, UseShellExecute = false };
      Process.Start(start);
      return 0;
    } catch (Exception e) {
      if (!(args.Length > 0 && (args[0] == "--check" || args[0] == "--scan-only")))
        MessageBox.Show("The academy could not open. " + e.Message, Title, MessageBoxButtons.OK, MessageBoxIcon.Hand);
      return 1;
    }
  }
}

static class LabReadiness {
  // Uninstall-registration DisplayName patterns (case-insensitive regex), by tool id.
  static readonly Dictionary<string, string> Patterns = new Dictionary<string, string> {
    { "vmware", "VMware Workstation" }, { "virtualbox", "VirtualBox" }, { "packettracer", "Packet Tracer" },
    { "wireshark", "^Wireshark" }, { "python", @"^Python 3\.\d+\.\d+ \((32|64)-bit\)" }, { "powershell", "^PowerShell" },
    { "git", "^Git version|^Git$" }, { "vscode", "Visual Studio Code" }, { "podman", "Podman" }, { "nmap", "^Nmap" },
    { "zap", "Zed Attack Proxy|OWASP ZAP|^ZAP " }, { "burp", "Burp Suite" }, { "autopsy", "^Autopsy" }, { "gns3", "^GNS3" },
    { "sysinternals", "Sysinternals" }
  };
  // Executable names looked for in PATH and the standard folders, by tool id.
  static readonly Dictionary<string, string[]> Commands = new Dictionary<string, string[]> {
    { "vmware", new[] { "vmware.exe" } }, { "virtualbox", new[] { "VirtualBox.exe", "VBoxManage.exe" } },
    { "packettracer", new[] { "PacketTracer.exe" } }, { "wireshark", new[] { "Wireshark.exe" } },
    { "python", new[] { "python.exe", "python3.exe" } }, { "powershell", new[] { "pwsh.exe", "powershell.exe" } },
    { "git", new[] { "git.exe" } }, { "vscode", new[] { "Code.exe" } }, { "podman", new[] { "podman.exe" } },
    { "nmap", new[] { "nmap.exe" } }, { "zap", new[] { "zap.exe" } }, { "burp", new[] { "BurpSuiteCommunity.exe", "BurpSuitePro.exe" } },
    { "autopsy", new[] { "autopsy64.exe", "autopsy.exe" } }, { "gns3", new[] { "gns3.exe" } },
    { "sysinternals", new[] { "procexp.exe", "procexp64.exe", "procmon.exe", "procmon64.exe", "Sysmon64.exe" } }
  };

  static void Found(Dictionary<string, object> results, string id, string method) {
    results[id] = new Dictionary<string, object> { { "found", true }, { "method", method } };
  }

  static object QueryHardware(string query, string property) {
    try {
      var options = new EnumerationOptions { ReturnImmediately = false, Timeout = TimeSpan.FromSeconds(3) };
      using (var searcher = new ManagementObjectSearcher(new ManagementScope(@"root\cimv2"), new ObjectQuery(query), options))
      using (ManagementObjectCollection items = searcher.Get())
        foreach (ManagementObject item in items)
          using (item) return item[property];
    } catch { }
    return null;
  }

  public static bool Write(string root) {
    try {
      var tools = new Dictionary<string, object>();
      foreach (var p in Patterns)
        tools[p.Key] = new Dictionary<string, object> { { "found", false }, { "method", "Not found in checked registrations/locations" } };

      foreach (RegistryHive hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
        foreach (RegistryView view in new[] { RegistryView.Registry64, RegistryView.Registry32 }) {
          try {
            using (RegistryKey baseKey = RegistryKey.OpenBaseKey(hive, view))
            using (RegistryKey uninstall = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")) {
              if (uninstall == null) continue;
              foreach (string name in uninstall.GetSubKeyNames()) {
                try {
                  using (RegistryKey app = uninstall.OpenSubKey(name)) {
                    string display = app != null ? app.GetValue("DisplayName") as string : null;
                    if (display == null) continue;
                    foreach (var p in Patterns)
                      if (Regex.IsMatch(display, p.Value, RegexOptions.IgnoreCase))
                        Found(tools, p.Key, "Windows installation registration; launch/version not verified");
                  }
                } catch { }
              }
            }
          } catch { }
        }

      var folders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
      foreach (string entry in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        if (!string.IsNullOrWhiteSpace(entry) && entry.IndexOf("WindowsApps", StringComparison.OrdinalIgnoreCase) < 0)
          folders.Add(entry.Trim('"'));
      string[] installDirs = { @"VMware\VMware Workstation", @"Oracle\VirtualBox", "Wireshark", @"Git\cmd", "Microsoft VS Code",
        @"Programs\Microsoft VS Code", @"RedHat\Podman", "Podman", "Nmap", "GNS3", @"ZAP\Zed Attack Proxy", "SysinternalsSuite", "Sysinternals" };
      foreach (string baseDir in new[] {
          Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
          Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
          Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) }) {
        try {
          foreach (string d in installDirs) folders.Add(Path.Combine(baseDir, d));
          foreach (string pt in Directory.GetDirectories(baseDir, "Cisco Packet Tracer*")) { folders.Add(pt); folders.Add(Path.Combine(pt, "bin")); }
        } catch { }
      }
      folders.Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0"));
      foreach (var c in Commands)
        foreach (string folder in folders)
          foreach (string exe in c.Value) {
            try { if (File.Exists(Path.Combine(folder, exe))) Found(tools, c.Key, "Executable found in PATH or a standard location; not executed"); } catch { }
          }

      try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Sysmon64")) if (k != null) Found(tools, "sysinternals", "Sysmon service registered; activity/configuration not verified"); } catch { }
      try { using (RegistryKey k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Sysmon")) if (k != null) Found(tools, "sysinternals", "Sysmon service registered; activity/configuration not verified"); } catch { }

      object ram = QueryHardware("SELECT TotalPhysicalMemory FROM Win32_ComputerSystem", "TotalPhysicalMemory");
      object virt = QueryHardware("SELECT VirtualizationFirmwareEnabled FROM Win32_Processor", "VirtualizationFirmwareEnabled");
      object free = null;
      try { free = Math.Round(new DriveInfo(Path.GetPathRoot(root)).AvailableFreeSpace / 1073741824.0, 1); } catch { }

      var hardware = new Dictionary<string, object> {
        { "ramGiB", ram != null ? (object)Math.Round(Convert.ToDouble(ram) / 1073741824.0, 1) : null },
        { "cpuThreads", Environment.ProcessorCount },
        { "is64Bit", Environment.Is64BitOperatingSystem },
        { "virtualizationReportedEnabled", virt },
        { "courseDiskFreeGiB", free }
      };
      var report = new Dictionary<string, object> {
        { "schema", 1 }, { "academy", "northstar" }, { "checkedAt", DateTime.UtcNow.ToString("o") }, { "scannerVersion", "1.0" },
        { "scope", "This Windows host only" }, { "hardware", hardware }, { "tools", tools }
      };
      string json = new JavaScriptSerializer().Serialize(report);
      string local = Path.Combine(root, CourseLayout.AppFolder, "Local");
      Directory.CreateDirectory(local);
      File.WriteAllText(Path.Combine(local, "pc-readiness.json"), json, Encoding.UTF8);
      File.WriteAllText(Path.Combine(local, "pc-readiness.js"), "window.NORTHSTAR_PC_CHECK=" + json + ";\n", Encoding.UTF8);
      return true;
    } catch { return false; }
  }
}
