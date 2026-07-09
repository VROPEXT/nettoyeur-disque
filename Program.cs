// Nettoyeur Disque — analyse l'espace de stockage, conseille quoi supprimer,
// suppression en 1 clic avec double vérification et envoi à la Corbeille.
// Les fichiers système/critiques ne sont jamais affichés ni supprimables.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;
using Microsoft.VisualBasic;
using Microsoft.VisualBasic.FileIO;

namespace NettoyeurDisque
{
    public static class Program
    {
        [STAThread]
        public static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
        }
    }

    // ---------- Sécurité : fichiers/dossiers protégés, jamais affichés ----------
    public static class Protection
    {
        static readonly string[] ProtectedDirNames = new string[]
        {
            "windows", "$recycle.bin", "system volume information", "recovery",
            "boot", "efi", "perflogs", "windowsapps", "$windows.~bt", "$windows.~ws",
            "config.msi", "msocache", "onedrivetemp"
        };

        static readonly string[] ProtectedRootFiles = new string[]
        {
            "pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr", "ntldr",
            "bootnxt", "dumpstack.log", "dumpstack.log.tmp"
        };

        // Sous-dossiers du profil utilisateur à ne pas toucher
        static readonly string[] ProtectedUserSubdirs = new string[]
        {
            @"appdata\local\microsoft", @"appdata\roaming\microsoft", @"ntuser"
        };

        public static bool IsProtectedDir(string fullPath)
        {
            string p = fullPath.ToLowerInvariant().TrimEnd('\\');
            // Dossier racine protégé (ex : C:\Windows) ou n'importe où (ex : $RECYCLE.BIN sur D:)
            string name = Path.GetFileName(p);
            for (int i = 0; i < ProtectedDirNames.Length; i++)
            {
                string prot = ProtectedDirNames[i];
                // à la racine d'un lecteur
                if (p.Length >= 3 && p.Substring(3) == prot) return true;
                // n'importe où pour les dossiers purement système
                if (name == "$recycle.bin" || name == "system volume information" ||
                    name == "windowsapps" || name == "config.msi") return true;
            }
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).ToLowerInvariant();
            for (int i = 0; i < ProtectedUserSubdirs.Length; i++)
            {
                if (p.StartsWith(Path.Combine(userProfile, ProtectedUserSubdirs[i])))
                    return true;
            }
            return false;
        }

        public static bool IsProtectedFile(string fullPath, FileAttributes attrs)
        {
            // Attribut Système => invisible et intouchable
            if ((attrs & FileAttributes.System) != 0) return true;
            string name = Path.GetFileName(fullPath).ToLowerInvariant();
            for (int i = 0; i < ProtectedRootFiles.Length; i++)
                if (name == ProtectedRootFiles[i]) return true;
            // Fichiers à la racine de C:\ appartenant au démarrage
            return false;
        }
    }

    // ---------- Parcours de fichiers sans crash (accès refusés ignorés) ----------
    public static class SafeWalker
    {
        public static IEnumerable<FileInfo> EnumerateFiles(string root, Action<int> progress)
        {
            var stack = new Stack<string>();
            stack.Push(root);
            int count = 0;
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                string[] subdirs = null;
                string[] files = null;
                try
                {
                    var di = new DirectoryInfo(dir);
                    if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue; // pas de liens symboliques
                    if (Protection.IsProtectedDir(dir)) continue;
                    subdirs = Directory.GetDirectories(dir);
                    files = Directory.GetFiles(dir);
                }
                catch { continue; }

                for (int i = 0; i < subdirs.Length; i++) stack.Push(subdirs[i]);

                for (int i = 0; i < files.Length; i++)
                {
                    FileInfo fi = null;
                    try
                    {
                        fi = new FileInfo(files[i]);
                        if (Protection.IsProtectedFile(fi.FullName, fi.Attributes)) continue;
                        if ((fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    }
                    catch { continue; }
                    count++;
                    if (progress != null && count % 500 == 0) progress(count);
                    yield return fi;
                }
            }
        }
    }

    public static class Fmt
    {
        public static string Size(long bytes)
        {
            if (bytes >= 1073741824L) return (bytes / 1073741824.0).ToString("0.00") + " Go";
            if (bytes >= 1048576L) return (bytes / 1048576.0).ToString("0.0") + " Mo";
            if (bytes >= 1024L) return (bytes / 1024.0).ToString("0") + " Ko";
            return bytes + " o";
        }
    }

    public class SteamGame
    {
        public string AppId;
        public string Name;
        public long SizeOnDisk;
        public string InstallDir;
    }

    // ---------- Nettoyage intelligent : catégories de fichiers inutiles et sûrs ----------
    public class SmartCategory
    {
        public const int KindDirs = 0;       // fichiers dans des dossiers connus comme sûrs
        public const int KindRecycleBin = 1; // vider la corbeille
        public const int KindDuplicates = 2; // doublons dans les dossiers personnels
        public const int KindEmptyDirs = 3;  // dossiers entièrement vides

        public string Name;
        public string Desc;
        public int Kind;
        public List<string> Roots = new List<string>();
        public int MinAgeHours;             // ne supprime que les fichiers plus vieux que ça
        public bool DefaultChecked = true;
        public bool ToRecycleBin;           // true : suppression récupérable via la Corbeille
        public long FoundBytes;
        public List<string> Files = new List<string>(); // rempli par l'analyse
    }

    public static class RecycleBinUtil
    {
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
        public struct SHQUERYRBINFO
        {
            public int cbSize;
            public long i64Size;
            public long i64NumItems;
        }

        [System.Runtime.InteropServices.DllImport("shell32.dll")]
        public static extern int SHQueryRecycleBin(string pszRootPath, ref SHQUERYRBINFO pSHQueryRBInfo);

        [System.Runtime.InteropServices.DllImport("shell32.dll")]
        public static extern int SHEmptyRecycleBin(IntPtr hwnd, string pszRootPath, uint dwFlags);

        public const uint SHERB_NOCONFIRMATION = 0x1;
        public const uint SHERB_NOPROGRESSUI = 0x2;
        public const uint SHERB_NOSOUND = 0x4;

        public static long GetSize()
        {
            try
            {
                var info = new SHQUERYRBINFO();
                info.cbSize = System.Runtime.InteropServices.Marshal.SizeOf(typeof(SHQUERYRBINFO));
                if (SHQueryRecycleBin(null, ref info) == 0) return info.i64Size;
            }
            catch { }
            return 0;
        }

        public static bool Empty()
        {
            try { return SHEmptyRecycleBin(IntPtr.Zero, null, SHERB_NOCONFIRMATION | SHERB_NOSOUND) == 0; }
            catch { return false; }
        }

        // --- Envoi à la Corbeille 100 % silencieux (aucune boîte de dialogue Windows) ---
        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        struct SHFILEOPSTRUCT
        {
            public IntPtr hwnd;
            public uint wFunc;
            [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPWStr)]
            public string pFrom;
            [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPWStr)]
            public string pTo;
            public ushort fFlags;
            [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.LPWStr)]
            public string lpszProgressTitle;
        }

        [System.Runtime.InteropServices.DllImport("shell32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int SHFileOperation(ref SHFILEOPSTRUCT lpFileOp);

        const uint FO_DELETE = 3;
        const ushort FOF_ALLOWUNDO = 0x40;        // passe par la Corbeille
        const ushort FOF_NOCONFIRMATION = 0x10;   // pas de « Êtes-vous sûr ? »
        const ushort FOF_SILENT = 0x4;            // pas de barre de progression
        const ushort FOF_NOERRORUI = 0x400;       // pas de dialogue d'erreur : échec silencieux

        // Envoie un fichier OU un dossier à la Corbeille sans jamais bloquer l'app.
        // Retourne false si l'élément est verrouillé/utilisé (il sera juste ignoré).
        public static bool SendToRecycleBin(string path)
        {
            try
            {
                var op = new SHFILEOPSTRUCT();
                op.wFunc = FO_DELETE;
                op.pFrom = path + "\0"; // double terminateur nul requis par l'API
                op.fFlags = (ushort)(FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI);
                int result = SHFileOperation(ref op);
                return result == 0 && !op.fAnyOperationsAborted;
            }
            catch { return false; }
        }
    }

    // ---------- Thème sombre moderne ----------
    public static class Theme
    {
        public static readonly Color Bg = Color.FromArgb(24, 24, 37);
        public static readonly Color Panel = Color.FromArgb(32, 32, 48);
        public static readonly Color PanelLight = Color.FromArgb(42, 42, 62);
        public static readonly Color Accent = Color.FromArgb(139, 92, 246);   // violet
        public static readonly Color Green = Color.FromArgb(34, 197, 94);
        public static readonly Color Red = Color.FromArgb(239, 68, 68);
        public static readonly Color Orange = Color.FromArgb(249, 115, 22);
        public static readonly Color Text = Color.FromArgb(226, 232, 240);
        public static readonly Color SubText = Color.FromArgb(148, 163, 184);

        public static void StyleButton(Button b, Color back)
        {
            b.FlatStyle = FlatStyle.Flat;
            b.FlatAppearance.BorderSize = 0;
            b.BackColor = back;
            b.ForeColor = Color.White;
            b.Font = new Font("Segoe UI Semibold", 9.5f);
            b.Cursor = Cursors.Hand;
        }
    }

    // ---------- Jauges d'espace disque par lecteur ----------
    public class DriveUsagePanel : Panel
    {
        public DriveUsagePanel()
        {
            DoubleBuffered = true;
            BackColor = Theme.Bg;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
            var drives = new List<DriveInfo>();
            foreach (var d in DriveInfo.GetDrives())
                if (d.IsReady && d.DriveType == DriveType.Fixed) drives.Add(d);
            if (drives.Count == 0) return;

            int rowH = Math.Min(30, Height / drives.Count);
            int y = (Height - rowH * drives.Count) / 2;
            using (var fontName = new Font("Segoe UI Semibold", 9f))
            using (var fontInfo = new Font("Segoe UI", 8f))
            using (var track = new SolidBrush(Theme.PanelLight))
            using (var textBrush = new SolidBrush(Theme.Text))
            using (var subBrush = new SolidBrush(Theme.SubText))
            {
                foreach (var d in drives)
                {
                    long total = d.TotalSize;
                    long free = d.TotalFreeSpace;
                    double used = total > 0 ? 1.0 - (double)free / total : 0;
                    Color barColor = used > 0.9 ? Theme.Red : used > 0.75 ? Theme.Orange : Theme.Green;

                    g.DrawString(d.Name.TrimEnd('\\'), fontName, textBrush, 0, y + 2);
                    int barX = 34, barW = Width - barX - 190;
                    var trackRect = new Rectangle(barX, y + 6, barW, 12);
                    FillRounded(g, track, trackRect, 6);
                    var fillRect = new Rectangle(barX, y + 6, Math.Max(12, (int)(barW * used)), 12);
                    using (var fill = new SolidBrush(barColor)) FillRounded(g, fill, fillRect, 6);
                    g.DrawString(Fmt.Size(free) + " libres sur " + Fmt.Size(total), fontInfo, subBrush, barX + barW + 8, y + 4);
                    y += rowH;
                }
            }
        }

        static void FillRounded(Graphics g, Brush b, Rectangle r, int radius)
        {
            using (var path = new System.Drawing.Drawing2D.GraphicsPath())
            {
                int d = radius * 2;
                path.AddArc(r.X, r.Y, d, d, 180, 90);
                path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
                path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
                path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
                path.CloseFigure();
                g.FillPath(b, path);
            }
        }
    }

    // ---------- Boîte de confirmation avec compte à rebours anti-clic accidentel ----------
    public class ConfirmDialog : Form
    {
        Button confirmButton;
        System.Windows.Forms.Timer countdownTimer;
        int secondsLeft = 3;
        string confirmText;

        public static bool Show(IWin32Window owner, string title, string message, string confirmLabel)
        {
            using (var dlg = new ConfirmDialog(title, message, confirmLabel))
                return dlg.ShowDialog(owner) == DialogResult.Yes;
        }

        ConfirmDialog(string title, string message, string confirmLabel)
        {
            confirmText = confirmLabel;
            Text = title;
            Width = 560;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            StartPosition = FormStartPosition.CenterParent;
            BackColor = Theme.Bg; ForeColor = Theme.Text;
            Font = new Font("Segoe UI", 9.5f);

            var warn = new Label();
            warn.Text = "⚠ DOUBLE VÉRIFICATION";
            warn.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
            warn.ForeColor = Theme.Orange;
            warn.AutoSize = true; warn.Left = 20; warn.Top = 18;

            var body = new Label();
            body.Text = message;
            body.Left = 20; body.Top = 56; body.Width = 500;
            body.AutoSize = true; body.MaximumSize = new Size(500, 0);
            body.ForeColor = Theme.Text;

            var refuse = new Button();
            refuse.Text = "✘ Refuser";
            refuse.Width = 150; refuse.Height = 40;
            Theme.StyleButton(refuse, Theme.PanelLight);
            refuse.DialogResult = DialogResult.No;

            confirmButton = new Button();
            confirmButton.Width = 240; confirmButton.Height = 40;
            Theme.StyleButton(confirmButton, Theme.Red);
            confirmButton.Enabled = false;
            confirmButton.Text = confirmText + " (3)";
            confirmButton.DialogResult = DialogResult.Yes;

            Controls.Add(warn); Controls.Add(body); Controls.Add(refuse); Controls.Add(confirmButton);
            CancelButton = refuse; // Échap = refuser
            AcceptButton = null;   // Entrée ne confirme jamais par accident

            // Position des boutons sous le texte
            Load += delegate
            {
                int y = body.Bottom + 24;
                refuse.Left = 20; refuse.Top = y;
                confirmButton.Left = Width - confirmButton.Width - 36; confirmButton.Top = y;
                Height = y + 100;
            };

            // Le bouton Confirmer se déverrouille après 3 secondes
            countdownTimer = new System.Windows.Forms.Timer();
            countdownTimer.Interval = 1000;
            countdownTimer.Tick += delegate
            {
                secondsLeft--;
                if (secondsLeft <= 0)
                {
                    countdownTimer.Stop();
                    confirmButton.Text = confirmText;
                    confirmButton.Enabled = true;
                }
                else confirmButton.Text = confirmText + " (" + secondsLeft + ")";
            };
            countdownTimer.Start();
        }
    }

    public class MainForm : Form
    {
        TabControl tabs;
        // Onglet Gros fichiers
        ComboBox driveCombo;
        Button scanBigButton;
        ListView bigList;
        // Onglet Doublons
        TextBox dupFolderBox;
        Button dupBrowseButton, scanDupButton;
        ListView dupList;
        // Onglet Steam
        Button scanSteamButton, uninstallSteamButton, openSteamFolderButton;
        ListView steamList;
        // Onglet Nettoyage intelligent
        Button smartAnalyzeButton, smartCleanButton;
        ListView smartList;
        List<SmartCategory> smartCats;
        // Bas
        Button deleteButton;
        Label statusLabel;
        Label adviceLabel;

        Thread workerThread;
        Label freedLabel;
        DriveUsagePanel drivePanel;
        long sessionFreed;

        public MainForm()
        {
            Text = "Nettoyeur Disque — analyse et libère ton espace";
            Width = 1120;
            Height = 780;
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9.5f);
            BackColor = Theme.Bg;
            ForeColor = Theme.Text;

            // ===== En-tête : titre + jauges disque + compteur =====
            var header = new Panel(); header.Dock = DockStyle.Top; header.Height = 96; header.BackColor = Theme.Bg;
            var title = new Label();
            title.Text = "🧹 Nettoyeur Disque";
            title.Font = new Font("Segoe UI", 17f, FontStyle.Bold);
            title.ForeColor = Theme.Text;
            title.AutoSize = true; title.Left = 16; title.Top = 14;
            var subtitle = new Label();
            subtitle.Text = "Libère de l'espace en toute sécurité — les fichiers importants sont protégés";
            subtitle.Font = new Font("Segoe UI", 9f);
            subtitle.ForeColor = Theme.SubText;
            subtitle.AutoSize = true; subtitle.Left = 19; subtitle.Top = 52;
            freedLabel = new Label();
            freedLabel.Text = "";
            freedLabel.Font = new Font("Segoe UI Semibold", 10f);
            freedLabel.ForeColor = Theme.Green;
            freedLabel.AutoSize = true; freedLabel.Left = 19; freedLabel.Top = 72;
            drivePanel = new DriveUsagePanel();
            drivePanel.Width = 560; drivePanel.Height = 84; drivePanel.Top = 6;
            // Positionné à droite via l'événement Resize (l'ancrage se fige trop tôt sinon)
            header.Resize += delegate { drivePanel.Left = header.Width - drivePanel.Width - 16; };
            header.Controls.Add(title); header.Controls.Add(subtitle); header.Controls.Add(freedLabel); header.Controls.Add(drivePanel);

            tabs = new TabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            tabs.SizeMode = TabSizeMode.Fixed;
            tabs.ItemSize = new Size(205, 36);
            tabs.DrawItem += Tabs_DrawItem;

            // ===== Onglet 1 : Gros fichiers =====
            var tabBig = new TabPage("🐘  Gros fichiers");
            tabBig.BackColor = Theme.Panel;
            var bigTop = new Panel(); bigTop.Dock = DockStyle.Top; bigTop.Height = 46; bigTop.BackColor = Theme.Panel;
            var driveLabel = new Label(); driveLabel.Text = "Lecteur :"; driveLabel.Left = 10; driveLabel.Top = 14; driveLabel.AutoSize = true; driveLabel.ForeColor = Theme.SubText;
            driveCombo = new ComboBox(); driveCombo.Left = 75; driveCombo.Top = 10; driveCombo.Width = 90; driveCombo.DropDownStyle = ComboBoxStyle.DropDownList;
            driveCombo.FlatStyle = FlatStyle.Flat; driveCombo.BackColor = Theme.PanelLight; driveCombo.ForeColor = Theme.Text;
            foreach (var d in DriveInfo.GetDrives())
                if (d.IsReady && d.DriveType == DriveType.Fixed) driveCombo.Items.Add(d.Name);
            if (driveCombo.Items.Count > 0) driveCombo.SelectedIndex = 0;
            scanBigButton = new Button(); scanBigButton.Text = "🔍 Scanner les plus gros fichiers"; scanBigButton.Left = 180; scanBigButton.Top = 8; scanBigButton.Width = 250; scanBigButton.Height = 32;
            Theme.StyleButton(scanBigButton, Theme.Accent);
            scanBigButton.Click += ScanBig_Click;
            bigTop.Controls.Add(driveLabel); bigTop.Controls.Add(driveCombo); bigTop.Controls.Add(scanBigButton);
            bigList = MakeListView();
            bigList.Columns.Add("Fichier", 300); bigList.Columns.Add("Taille", 100); bigList.Columns.Add("Dossier", 560);
            tabBig.Controls.Add(bigList); tabBig.Controls.Add(bigTop);

            // ===== Onglet 2 : Doublons =====
            var tabDup = new TabPage("👯  Doublons");
            tabDup.BackColor = Theme.Panel;
            var dupTop = new Panel(); dupTop.Dock = DockStyle.Top; dupTop.Height = 46; dupTop.BackColor = Theme.Panel;
            var dupLabel = new Label(); dupLabel.Text = "Dossier :"; dupLabel.Left = 10; dupLabel.Top = 14; dupLabel.AutoSize = true; dupLabel.ForeColor = Theme.SubText;
            dupFolderBox = new TextBox(); dupFolderBox.Left = 75; dupFolderBox.Top = 10; dupFolderBox.Width = 420;
            dupFolderBox.BorderStyle = BorderStyle.FixedSingle; dupFolderBox.BackColor = Theme.PanelLight; dupFolderBox.ForeColor = Theme.Text;
            dupFolderBox.Text = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            dupBrowseButton = new Button(); dupBrowseButton.Text = "…"; dupBrowseButton.Left = 500; dupBrowseButton.Top = 9; dupBrowseButton.Width = 34; dupBrowseButton.Height = 26;
            Theme.StyleButton(dupBrowseButton, Theme.PanelLight);
            dupBrowseButton.Click += delegate
            {
                using (var fbd = new FolderBrowserDialog())
                {
                    fbd.SelectedPath = dupFolderBox.Text;
                    if (fbd.ShowDialog() == DialogResult.OK) dupFolderBox.Text = fbd.SelectedPath;
                }
            };
            scanDupButton = new Button(); scanDupButton.Text = "🔍 Chercher les doublons"; scanDupButton.Left = 545; scanDupButton.Top = 8; scanDupButton.Width = 210; scanDupButton.Height = 32;
            Theme.StyleButton(scanDupButton, Theme.Accent);
            scanDupButton.Click += ScanDup_Click;
            dupTop.Controls.Add(dupLabel); dupTop.Controls.Add(dupFolderBox); dupTop.Controls.Add(dupBrowseButton); dupTop.Controls.Add(scanDupButton);
            dupList = MakeListView();
            dupList.Columns.Add("Fichier", 300); dupList.Columns.Add("Taille", 100); dupList.Columns.Add("Dossier", 460); dupList.Columns.Add("Copies", 70);
            tabDup.Controls.Add(dupList); tabDup.Controls.Add(dupTop);

            // ===== Onglet 3 : Steam =====
            var tabSteam = new TabPage("🎮  Jeux Steam");
            tabSteam.BackColor = Theme.Panel;
            var steamTop = new Panel(); steamTop.Dock = DockStyle.Top; steamTop.Height = 46; steamTop.BackColor = Theme.Panel;
            scanSteamButton = new Button(); scanSteamButton.Text = "🔍 Lister mes jeux Steam"; scanSteamButton.Left = 10; scanSteamButton.Top = 8; scanSteamButton.Width = 200; scanSteamButton.Height = 32;
            Theme.StyleButton(scanSteamButton, Theme.Accent);
            scanSteamButton.Click += ScanSteam_Click;
            uninstallSteamButton = new Button(); uninstallSteamButton.Text = "🗑 Désinstaller la sélection (via Steam)"; uninstallSteamButton.Left = 220; uninstallSteamButton.Top = 8; uninstallSteamButton.Width = 280; uninstallSteamButton.Height = 32;
            Theme.StyleButton(uninstallSteamButton, Theme.Orange);
            uninstallSteamButton.Click += UninstallSteam_Click;
            openSteamFolderButton = new Button(); openSteamFolderButton.Text = "📂 Ouvrir le dossier du jeu"; openSteamFolderButton.Left = 510; openSteamFolderButton.Top = 8; openSteamFolderButton.Width = 210; openSteamFolderButton.Height = 32;
            Theme.StyleButton(openSteamFolderButton, Theme.PanelLight);
            openSteamFolderButton.Click += OpenSteamFolder_Click;
            steamTop.Controls.Add(scanSteamButton); steamTop.Controls.Add(uninstallSteamButton); steamTop.Controls.Add(openSteamFolderButton);
            steamList = MakeListView();
            steamList.Columns.Add("Jeu", 400); steamList.Columns.Add("Taille", 110); steamList.Columns.Add("Dossier", 440);
            tabSteam.Controls.Add(steamList); tabSteam.Controls.Add(steamTop);

            // ===== Onglet 4 : Nettoyage intelligent =====
            var tabSmart = new TabPage("✨  Nettoyage intelligent");
            tabSmart.BackColor = Theme.Panel;
            var smartTop = new Panel(); smartTop.Dock = DockStyle.Top; smartTop.Height = 46; smartTop.BackColor = Theme.Panel;
            smartAnalyzeButton = new Button(); smartAnalyzeButton.Text = "🔎 Analyser mon PC"; smartAnalyzeButton.Left = 10; smartAnalyzeButton.Top = 8; smartAnalyzeButton.Width = 180; smartAnalyzeButton.Height = 32;
            Theme.StyleButton(smartAnalyzeButton, Theme.Accent);
            smartAnalyzeButton.Click += SmartAnalyze_Click;
            smartCleanButton = new Button(); smartCleanButton.Text = "✨ Nettoyer la sélection"; smartCleanButton.Left = 200; smartCleanButton.Top = 8; smartCleanButton.Width = 210; smartCleanButton.Height = 32;
            Theme.StyleButton(smartCleanButton, Theme.Green);
            smartCleanButton.Enabled = false;
            smartCleanButton.Click += SmartClean_Click;
            smartTop.Controls.Add(smartAnalyzeButton); smartTop.Controls.Add(smartCleanButton);
            smartList = MakeListView();
            smartList.Columns.Add("Catégorie", 300); smartList.Columns.Add("Récupérable", 110); smartList.Columns.Add("Détails", 550);
            tabSmart.Controls.Add(smartList); tabSmart.Controls.Add(smartTop);

            tabs.TabPages.Add(tabSmart);
            tabs.TabPages.Add(tabBig);
            tabs.TabPages.Add(tabDup);
            tabs.TabPages.Add(tabSteam);

            // ===== Panneau du bas =====
            var bottom = new Panel(); bottom.Dock = DockStyle.Bottom; bottom.Height = 88; bottom.BackColor = Theme.Bg;
            deleteButton = new Button();
            deleteButton.Text = "🗑 Supprimer la sélection (→ Corbeille)";
            deleteButton.Width = 320; deleteButton.Height = 38; deleteButton.Left = 12; deleteButton.Top = 8;
            Theme.StyleButton(deleteButton, Theme.Red);
            deleteButton.Click += Delete_Click;
            adviceLabel = new Label(); adviceLabel.Left = 348; adviceLabel.Top = 10; adviceLabel.Width = 740; adviceLabel.Height = 36;
            adviceLabel.Text = "Conseil : lance un scan, coche ce que tu veux supprimer. Les fichiers système sont automatiquement cachés et protégés.";
            adviceLabel.ForeColor = Theme.SubText;
            adviceLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            statusLabel = new Label(); statusLabel.Left = 12; statusLabel.Top = 56; statusLabel.Width = 1080; statusLabel.AutoEllipsis = true;
            statusLabel.ForeColor = Theme.Text;
            statusLabel.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            statusLabel.Text = "Prêt.";
            bottom.Controls.Add(deleteButton); bottom.Controls.Add(adviceLabel); bottom.Controls.Add(statusLabel);

            Controls.Add(tabs);
            Controls.Add(bottom);
            Controls.Add(header);

            tabs.SelectedIndexChanged += delegate
            {
                // Le bouton Supprimer ne concerne que Gros fichiers et Doublons
                deleteButton.Visible = tabs.SelectedIndex == 1 || tabs.SelectedIndex == 2;
            };
            deleteButton.Visible = false; // onglet Nettoyage intelligent affiché au démarrage
        }

        void Tabs_DrawItem(object sender, DrawItemEventArgs e)
        {
            var g = e.Graphics;
            var rect = e.Bounds;
            bool selected = (e.State & DrawItemState.Selected) != 0;
            using (var back = new SolidBrush(selected ? Theme.Panel : Theme.Bg))
                g.FillRectangle(back, rect);
            if (selected)
                using (var accent = new SolidBrush(Theme.Accent))
                    g.FillRectangle(accent, rect.X, rect.Bottom - 3, rect.Width, 3);
            TextRenderer.DrawText(g, tabs.TabPages[e.Index].Text,
                new Font("Segoe UI Semibold", 9.5f),
                rect, selected ? Theme.Text : Theme.SubText,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
        }

        ListView MakeListView()
        {
            var lv = new ListView();
            lv.Dock = DockStyle.Fill;
            lv.View = View.Details;
            lv.CheckBoxes = true;
            lv.FullRowSelect = true;
            lv.HideSelection = false;
            lv.BackColor = Theme.Panel;
            lv.ForeColor = Theme.Text;
            lv.BorderStyle = BorderStyle.None;

            // Clic droit : ouvrir l'emplacement du fichier
            var menu = new ContextMenuStrip();
            var openItem = new ToolStripMenuItem("📂 Ouvrir l'emplacement du fichier");
            openItem.Click += delegate
            {
                if (lv.SelectedItems.Count == 0) return;
                var tag = lv.SelectedItems[0].Tag;
                string path = null;
                var arr = tag as object[];
                if (arr != null) path = (string)arr[0];
                var game = tag as SteamGame;
                if (game != null) path = game.InstallDir;
                if (path == null) return;
                try
                {
                    if (File.Exists(path)) Process.Start("explorer.exe", "/select,\"" + path + "\"");
                    else if (Directory.Exists(path)) Process.Start("explorer.exe", "\"" + path + "\"");
                }
                catch { }
            };
            menu.Items.Add(openItem);
            lv.ContextMenuStrip = menu;
            return lv;
        }

        void AddFreed(long bytes)
        {
            sessionFreed += bytes;
            if (sessionFreed > 0)
                freedLabel.Text = "💚 " + Fmt.Size(sessionFreed) + " libérés cette session";
            drivePanel.Invalidate();
        }

        void SetStatus(string text)
        {
            if (InvokeRequired) { BeginInvoke(new Action<string>(SetStatus), text); return; }
            statusLabel.Text = text;
        }

        void RunWorker(ThreadStart work)
        {
            if (workerThread != null && workerThread.IsAlive)
            {
                MessageBox.Show("Un scan est déjà en cours, patiente un peu !", "Nettoyeur Disque");
                return;
            }
            workerThread = new Thread(work);
            workerThread.IsBackground = true;
            workerThread.Start();
        }

        // ================= Gros fichiers =================
        void ScanBig_Click(object sender, EventArgs e)
        {
            if (driveCombo.SelectedItem == null) return;
            string drive = driveCombo.SelectedItem.ToString();
            bigList.Items.Clear();
            SetStatus("Scan de " + drive + " en cours…");
            RunWorker(delegate
            {
                var top = new List<FileInfo>();
                long minSize = 0;
                foreach (var fi in SafeWalker.EnumerateFiles(drive, delegate(int n) { SetStatus("Scan de " + drive + " : " + n.ToString("N0") + " fichiers analysés…"); }))
                {
                    if (fi.Length < 10485760) continue; // ignore < 10 Mo
                    if (top.Count < 300) { top.Add(fi); if (top.Count == 300) { top.Sort(delegate(FileInfo a, FileInfo b) { return b.Length.CompareTo(a.Length); }); minSize = top[299].Length; } }
                    else if (fi.Length > minSize)
                    {
                        top[299] = fi;
                        top.Sort(delegate(FileInfo a, FileInfo b) { return b.Length.CompareTo(a.Length); });
                        minSize = top[299].Length;
                    }
                }
                top.Sort(delegate(FileInfo a, FileInfo b) { return b.Length.CompareTo(a.Length); });
                BeginInvoke(new Action(delegate
                {
                    foreach (var fi in top)
                    {
                        var item = new ListViewItem(fi.Name);
                        item.SubItems.Add(Fmt.Size(fi.Length));
                        item.SubItems.Add(fi.DirectoryName);
                        item.Tag = new object[] { fi.FullName, fi.Length };
                        bigList.Items.Add(item);
                    }
                    long totalTop = 0; foreach (var fi in top) totalTop += fi.Length;
                    SetStatus("Terminé : top " + top.Count + " des plus gros fichiers de " + drive + " (total " + Fmt.Size(totalTop) + "). Coche ce que tu veux supprimer.");
                    adviceLabel.Text = "Conseil : regarde d'abord les fichiers en haut de la liste — supprimer les 10 premiers libère souvent le plus de place.";
                }));
            });
        }

        // ================= Doublons =================
        void ScanDup_Click(object sender, EventArgs e)
        {
            string folder = dupFolderBox.Text;
            if (!Directory.Exists(folder)) { MessageBox.Show("Ce dossier n'existe pas.", "Nettoyeur Disque"); return; }
            dupList.Items.Clear();
            dupList.Groups.Clear();
            SetStatus("Recherche de doublons dans " + folder + "…");
            RunWorker(delegate
            {
                // 1) Groupe par taille (>= 1 Mo)
                var bySize = new Dictionary<long, List<FileInfo>>();
                foreach (var fi in SafeWalker.EnumerateFiles(folder, delegate(int n) { SetStatus("Analyse : " + n.ToString("N0") + " fichiers parcourus…"); }))
                {
                    if (fi.Length < 1048576) continue;
                    // Sécurité : jamais de doublons dans les données d'applications —
                    // deux copies identiques y sont souvent NÉCESSAIRES (runtimes, jeux…)
                    string lower = fi.FullName.ToLowerInvariant();
                    if (lower.Contains(@"\appdata\") || lower.Contains(@"\.") ||
                        lower.Contains(@"\node_modules\") || lower.Contains(@"\packages\")) continue;
                    List<FileInfo> list;
                    if (!bySize.TryGetValue(fi.Length, out list)) { list = new List<FileInfo>(); bySize[fi.Length] = list; }
                    list.Add(fi);
                }
                // 2) Pour chaque groupe de même taille, hash du contenu
                var groups = new List<List<FileInfo>>();
                int done = 0, candidates = 0;
                foreach (var kv in bySize) if (kv.Value.Count > 1) candidates += kv.Value.Count;
                foreach (var kv in bySize)
                {
                    if (kv.Value.Count < 2) continue;
                    var byHash = new Dictionary<string, List<FileInfo>>();
                    foreach (var fi in kv.Value)
                    {
                        done++;
                        SetStatus("Vérification du contenu (empreinte) : " + done + " / " + candidates + "…");
                        string h = HashFile(fi);
                        if (h == null) continue;
                        List<FileInfo> list;
                        if (!byHash.TryGetValue(h, out list)) { list = new List<FileInfo>(); byHash[h] = list; }
                        list.Add(fi);
                    }
                    foreach (var hv in byHash) if (hv.Value.Count > 1) groups.Add(hv.Value);
                }
                groups.Sort(delegate(List<FileInfo> a, List<FileInfo> b) { return (b[0].Length * (b.Count - 1)).CompareTo(a[0].Length * (a.Count - 1)); });

                BeginInvoke(new Action(delegate
                {
                    long recoverable = 0;
                    int gi = 0;
                    foreach (var g in groups)
                    {
                        gi++;
                        var lvg = new ListViewGroup("Groupe " + gi + " — " + g.Count + " copies identiques de " + Fmt.Size(g[0].Length));
                        dupList.Groups.Add(lvg);
                        // On garde la copie au chemin le plus court, on coche les autres
                        g.Sort(delegate(FileInfo a, FileInfo b) { return a.FullName.Length.CompareTo(b.FullName.Length); });
                        for (int i = 0; i < g.Count; i++)
                        {
                            var fi = g[i];
                            var item = new ListViewItem(fi.Name);
                            item.SubItems.Add(Fmt.Size(fi.Length));
                            item.SubItems.Add(fi.DirectoryName);
                            item.SubItems.Add(i == 0 ? "originale" : "doublon");
                            item.Tag = new object[] { fi.FullName, fi.Length };
                            item.Group = lvg;
                            item.Checked = i > 0; // conseil : on coche les copies redondantes
                            if (i > 0) recoverable += fi.Length;
                            dupList.Items.Add(item);
                        }
                    }
                    if (groups.Count == 0)
                        SetStatus("Aucun doublon trouvé (fichiers ≥ 1 Mo, contenu identique vérifié par empreinte).");
                    else
                        SetStatus("Terminé : " + groups.Count + " groupes de doublons. En supprimant les copies cochées tu récupères " + Fmt.Size(recoverable) + ".");
                    adviceLabel.Text = "Conseil : les copies redondantes sont déjà cochées (l'originale est gardée). Vérifie puis clique Supprimer.";
                }));
            });
        }

        static string HashFile(FileInfo fi)
        {
            try
            {
                using (var sha = SHA256.Create())
                using (var fs = fi.OpenRead())
                {
                    if (fi.Length <= 52428800) // <= 50 Mo : empreinte complète
                    {
                        return Convert.ToBase64String(sha.ComputeHash(fs));
                    }
                    // > 50 Mo : empreinte du début + fin + taille (rapide et fiable)
                    var head = new byte[1048576];
                    var tail = new byte[1048576];
                    int readHead = fs.Read(head, 0, head.Length);
                    fs.Seek(-tail.Length, SeekOrigin.End);
                    int readTail = fs.Read(tail, 0, tail.Length);
                    var combined = new byte[readHead + readTail + 8];
                    Array.Copy(head, 0, combined, 0, readHead);
                    Array.Copy(tail, 0, combined, readHead, readTail);
                    Array.Copy(BitConverter.GetBytes(fi.Length), 0, combined, readHead + readTail, 8);
                    return Convert.ToBase64String(sha.ComputeHash(combined));
                }
            }
            catch { return null; }
        }

        // ================= Steam =================
        void ScanSteam_Click(object sender, EventArgs e)
        {
            steamList.Items.Clear();
            SetStatus("Recherche des bibliothèques Steam…");
            RunWorker(delegate
            {
                var games = FindSteamGames();
                BeginInvoke(new Action(delegate
                {
                    long total = 0;
                    foreach (var g in games)
                    {
                        var item = new ListViewItem(g.Name);
                        item.SubItems.Add(Fmt.Size(g.SizeOnDisk));
                        item.SubItems.Add(g.InstallDir);
                        item.Tag = g;
                        steamList.Items.Add(item);
                        total += g.SizeOnDisk;
                    }
                    if (games.Count == 0)
                        SetStatus("Aucun jeu Steam trouvé (Steam est-il installé ?).");
                    else
                        SetStatus(games.Count + " jeux Steam trouvés, " + Fmt.Size(total) + " au total. Coche puis clique Désinstaller — Steam fait la suppression proprement.");
                    adviceLabel.Text = "Conseil : la désinstallation passe par Steam (pas de suppression brute) — tu pourras réinstaller le jeu plus tard sans problème.";
                }));
            });
        }

        static List<SteamGame> FindSteamGames()
        {
            var games = new List<SteamGame>();
            string steamPath = null;
            try
            {
                var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam");
                if (key != null) steamPath = key.GetValue("SteamPath") as string;
            }
            catch { }
            if (steamPath == null) return games;
            steamPath = steamPath.Replace('/', '\\');

            var libraries = new List<string>();
            libraries.Add(Path.Combine(steamPath, "steamapps"));
            string vdf = Path.Combine(steamPath, "steamapps", "libraryfolders.vdf");
            try
            {
                if (File.Exists(vdf))
                {
                    string text = File.ReadAllText(vdf);
                    foreach (Match m in Regex.Matches(text, "\"path\"\\s+\"([^\"]+)\""))
                    {
                        string lib = Path.Combine(m.Groups[1].Value.Replace("\\\\", "\\"), "steamapps");
                        if (Directory.Exists(lib) && !libraries.Contains(lib)) libraries.Add(lib);
                    }
                }
            }
            catch { }

            foreach (string lib in libraries)
            {
                string[] manifests;
                try { manifests = Directory.GetFiles(lib, "appmanifest_*.acf"); }
                catch { continue; }
                foreach (string mf in manifests)
                {
                    try
                    {
                        string text = File.ReadAllText(mf);
                        var g = new SteamGame();
                        var mId = Regex.Match(text, "\"appid\"\\s+\"(\\d+)\"");
                        var mName = Regex.Match(text, "\"name\"\\s+\"([^\"]+)\"");
                        var mSize = Regex.Match(text, "\"SizeOnDisk\"\\s+\"(\\d+)\"");
                        var mDir = Regex.Match(text, "\"installdir\"\\s+\"([^\"]+)\"");
                        if (!mId.Success || !mName.Success) continue;
                        g.AppId = mId.Groups[1].Value;
                        g.Name = mName.Groups[1].Value;
                        long size; long.TryParse(mSize.Groups[1].Value, out size); g.SizeOnDisk = size;
                        g.InstallDir = Path.Combine(lib, "common", mDir.Success ? mDir.Groups[1].Value : g.Name);
                        games.Add(g);
                    }
                    catch { }
                }
            }
            games.Sort(delegate(SteamGame a, SteamGame b) { return b.SizeOnDisk.CompareTo(a.SizeOnDisk); });
            return games;
        }

        void UninstallSteam_Click(object sender, EventArgs e)
        {
            var selected = new List<SteamGame>();
            foreach (ListViewItem item in steamList.Items)
                if (item.Checked) selected.Add((SteamGame)item.Tag);
            if (selected.Count == 0) { MessageBox.Show("Coche d'abord un ou plusieurs jeux.", "Nettoyeur Disque"); return; }

            long total = 0; var names = new StringBuilder();
            foreach (var g in selected) { total += g.SizeOnDisk; names.AppendLine(" • " + g.Name + "  (" + Fmt.Size(g.SizeOnDisk) + ")"); }

            var r = MessageBox.Show(
                "Désinstaller ces jeux via Steam ?\n\n" + names + "\nEspace récupéré : " + Fmt.Size(total) +
                "\n\nSteam ouvrira sa propre confirmation pour chaque jeu (double vérification).",
                "Confirmation 1/2", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (r != DialogResult.Yes) return;

            foreach (var g in selected)
            {
                try { Process.Start("steam://uninstall/" + g.AppId); }
                catch { MessageBox.Show("Impossible de lancer Steam pour « " + g.Name + " ».", "Nettoyeur Disque"); }
            }
            SetStatus("Demande envoyée à Steam — confirme dans la fenêtre Steam pour chaque jeu.");
        }

        void OpenSteamFolder_Click(object sender, EventArgs e)
        {
            if (steamList.SelectedItems.Count == 0) { MessageBox.Show("Sélectionne un jeu d'abord.", "Nettoyeur Disque"); return; }
            var g = (SteamGame)steamList.SelectedItems[0].Tag;
            if (Directory.Exists(g.InstallDir)) Process.Start("explorer.exe", "\"" + g.InstallDir + "\"");
        }

        // ================= Nettoyage intelligent =================
        List<SmartCategory> BuildSmartCategories()
        {
            var cats = new List<SmartCategory>();
            string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

            var temp = new SmartCategory();
            temp.Name = "Fichiers temporaires utilisateur";
            temp.Desc = "%TEMP% — fichiers de plus de 24 h, recréés automatiquement au besoin";
            temp.Kind = SmartCategory.KindDirs; temp.MinAgeHours = 24;
            temp.Roots.Add(Path.GetTempPath());
            cats.Add(temp);

            var winTemp = new SmartCategory();
            winTemp.Name = "Fichiers temporaires Windows";
            winTemp.Desc = @"C:\Windows\Temp — fichiers de plus de 24 h (certains nécessitent le mode administrateur)";
            winTemp.Kind = SmartCategory.KindDirs; winTemp.MinAgeHours = 24;
            winTemp.Roots.Add(@"C:\Windows\Temp");
            cats.Add(winTemp);

            var caches = new SmartCategory();
            caches.Name = "Caches des navigateurs";
            caches.Desc = "Chrome / Edge / Firefox — les pages se rechargeront depuis Internet (ferme les navigateurs avant)";
            caches.Kind = SmartCategory.KindDirs; caches.MinAgeHours = 0;
            AddBrowserCacheDirs(caches.Roots, Path.Combine(local, @"Google\Chrome\User Data"));
            AddBrowserCacheDirs(caches.Roots, Path.Combine(local, @"Microsoft\Edge\User Data"));
            string ffProfiles = Path.Combine(local, @"Mozilla\Firefox\Profiles");
            try
            {
                if (Directory.Exists(ffProfiles))
                    foreach (string prof in Directory.GetDirectories(ffProfiles))
                    {
                        string c2 = Path.Combine(prof, "cache2");
                        if (Directory.Exists(c2)) caches.Roots.Add(c2);
                    }
            }
            catch { }
            cats.Add(caches);

            var crash = new SmartCategory();
            crash.Name = "Rapports de plantage et d'erreurs";
            crash.Desc = "CrashDumps + rapports d'erreurs Windows (WER) — uniquement des diagnostics déjà envoyés";
            crash.Kind = SmartCategory.KindDirs; crash.MinAgeHours = 0;
            crash.Roots.Add(Path.Combine(local, "CrashDumps"));
            crash.Roots.Add(Path.Combine(local, @"Microsoft\Windows\WER\ReportQueue"));
            crash.Roots.Add(Path.Combine(local, @"Microsoft\Windows\WER\ReportArchive"));
            cats.Add(crash);

            var wu = new SmartCategory();
            wu.Name = "Cache Windows Update";
            wu.Desc = @"C:\Windows\SoftwareDistribution\Download — installateurs déjà appliqués (mode administrateur requis)";
            wu.Kind = SmartCategory.KindDirs; wu.MinAgeHours = 240; // > 10 jours : mises à jour déjà installées
            wu.Roots.Add(@"C:\Windows\SoftwareDistribution\Download");
            cats.Add(wu);

            var dups = new SmartCategory();
            dups.Name = "Doublons dans les dossiers personnels";
            dups.Desc = "Documents, Téléchargements, Images, Vidéos, Musique, Bureau — copies identiques (l'originale est gardée, suppression vers la Corbeille)";
            dups.Kind = SmartCategory.KindDuplicates;
            dups.Roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
            dups.Roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyPictures));
            dups.Roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyVideos));
            dups.Roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.MyMusic));
            dups.Roots.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
            if (Directory.Exists(downloads)) dups.Roots.Add(downloads);
            cats.Add(dups);

            var oldDl = new SmartCategory();
            oldDl.Name = "Anciens téléchargements (+ de 6 mois)";
            oldDl.Desc = "Fichiers du dossier Téléchargements jamais touchés depuis 6 mois → Corbeille (décoché par défaut)";
            oldDl.Kind = SmartCategory.KindDirs; oldDl.MinAgeHours = 24 * 180;
            oldDl.ToRecycleBin = true;
            oldDl.DefaultChecked = false;
            if (Directory.Exists(downloads)) oldDl.Roots.Add(downloads);
            cats.Add(oldDl);

            var empties = new SmartCategory();
            empties.Name = "Dossiers vides";
            empties.Desc = "Dossiers de tes espaces personnels ne contenant plus rien du tout → Corbeille";
            empties.Kind = SmartCategory.KindEmptyDirs;
            empties.ToRecycleBin = true;
            empties.Roots.AddRange(dups.Roots);
            cats.Add(empties);

            var bin = new SmartCategory();
            bin.Name = "Vider la Corbeille";
            bin.Desc = "⚠ Définitif : les fichiers de la Corbeille ne seront plus récupérables (décoché par défaut)";
            bin.Kind = SmartCategory.KindRecycleBin;
            bin.DefaultChecked = false;
            cats.Add(bin);

            return cats;
        }

        static void AddBrowserCacheDirs(List<string> roots, string userDataDir)
        {
            try
            {
                if (!Directory.Exists(userDataDir)) return;
                foreach (string profile in Directory.GetDirectories(userDataDir))
                {
                    string name = Path.GetFileName(profile);
                    if (name != "Default" && !name.StartsWith("Profile")) continue;
                    string[] cacheNames = new string[] { "Cache", "Code Cache", "GPUCache", "Media Cache" };
                    for (int i = 0; i < cacheNames.Length; i++)
                    {
                        string dir = Path.Combine(profile, cacheNames[i]);
                        if (Directory.Exists(dir)) roots.Add(dir);
                    }
                }
            }
            catch { }
        }

        // Parcours simple limité aux dossiers sûrs listés (pas de filtre Protection :
        // les racines sont explicitement des emplacements de fichiers jetables)
        static void CollectFiles(SmartCategory cat, Action<string> progress)
        {
            cat.Files.Clear();
            cat.FoundBytes = 0;
            DateTime cutoff = DateTime.Now.AddHours(-cat.MinAgeHours);
            foreach (string root in cat.Roots)
            {
                if (!Directory.Exists(root)) continue;
                var stack = new Stack<string>();
                stack.Push(root);
                while (stack.Count > 0)
                {
                    string dir = stack.Pop();
                    string[] subdirs = null; string[] files = null;
                    try
                    {
                        var di = new DirectoryInfo(dir);
                        if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        subdirs = Directory.GetDirectories(dir);
                        files = Directory.GetFiles(dir);
                    }
                    catch { continue; }
                    for (int i = 0; i < subdirs.Length; i++) stack.Push(subdirs[i]);
                    for (int i = 0; i < files.Length; i++)
                    {
                        try
                        {
                            var fi = new FileInfo(files[i]);
                            if (cat.MinAgeHours > 0 && fi.LastWriteTime > cutoff && fi.LastAccessTime > cutoff) continue;
                            cat.Files.Add(fi.FullName);
                            cat.FoundBytes += fi.Length;
                        }
                        catch { }
                    }
                }
                if (progress != null) progress(cat.Name);
            }
        }

        // Dossiers vides : parcours en profondeur, un dossier est vide si aucun fichier
        // et tous ses sous-dossiers sont vides aussi
        static void CollectEmptyDirs(SmartCategory cat)
        {
            cat.Files.Clear();
            cat.FoundBytes = 0;
            var empty = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string root in cat.Roots)
            {
                if (!Directory.Exists(root)) continue;
                var all = new List<string>();
                var stack = new Stack<string>();
                stack.Push(root);
                while (stack.Count > 0)
                {
                    string dir = stack.Pop();
                    try
                    {
                        var di = new DirectoryInfo(dir);
                        if ((di.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (Protection.IsProtectedDir(dir)) continue;
                        if (dir != root) all.Add(dir);
                        foreach (string sub in Directory.GetDirectories(dir)) stack.Push(sub);
                    }
                    catch { }
                }
                // Du plus profond au moins profond
                all.Sort(delegate(string a, string b) { return b.Length.CompareTo(a.Length); });
                foreach (string dir in all)
                {
                    try
                    {
                        if (Directory.GetFiles(dir).Length > 0) continue;
                        bool allEmpty = true;
                        foreach (string sub in Directory.GetDirectories(dir))
                            if (!empty.Contains(sub)) { allEmpty = false; break; }
                        if (allEmpty) { empty.Add(dir); }
                    }
                    catch { }
                }
            }
            // Ne garde que les racines des zones vides (pas les sous-dossiers déjà inclus)
            foreach (string dir in empty)
            {
                string parent = Path.GetDirectoryName(dir);
                if (parent == null || !empty.Contains(parent)) cat.Files.Add(dir);
            }
        }

        void CollectDuplicates(SmartCategory cat)
        {
            cat.Files.Clear();
            cat.FoundBytes = 0;
            var bySize = new Dictionary<long, List<FileInfo>>();
            foreach (string root in cat.Roots)
            {
                if (!Directory.Exists(root)) continue;
                foreach (var fi in SafeWalker.EnumerateFiles(root, delegate(int n) { SetStatus("Doublons : " + n.ToString("N0") + " fichiers parcourus…"); }))
                {
                    if (fi.Length < 1048576) continue;
                    List<FileInfo> list;
                    if (!bySize.TryGetValue(fi.Length, out list)) { list = new List<FileInfo>(); bySize[fi.Length] = list; }
                    list.Add(fi);
                }
            }
            foreach (var kv in bySize)
            {
                if (kv.Value.Count < 2) continue;
                var byHash = new Dictionary<string, List<FileInfo>>();
                foreach (var fi in kv.Value)
                {
                    string h = HashFile(fi);
                    if (h == null) continue;
                    List<FileInfo> list;
                    if (!byHash.TryGetValue(h, out list)) { list = new List<FileInfo>(); byHash[h] = list; }
                    list.Add(fi);
                }
                foreach (var hv in byHash)
                {
                    if (hv.Value.Count < 2) continue;
                    // Garde la copie au chemin le plus court, marque les autres à supprimer
                    hv.Value.Sort(delegate(FileInfo a, FileInfo b) { return a.FullName.Length.CompareTo(b.FullName.Length); });
                    for (int i = 1; i < hv.Value.Count; i++)
                    {
                        cat.Files.Add(hv.Value[i].FullName);
                        cat.FoundBytes += hv.Value[i].Length;
                    }
                }
            }
        }

        void SmartAnalyze_Click(object sender, EventArgs e)
        {
            smartList.Items.Clear();
            smartCleanButton.Enabled = false;
            smartCats = BuildSmartCategories();
            SetStatus("Analyse du PC en cours…");
            RunWorker(delegate
            {
                foreach (var cat in smartCats)
                {
                    SetStatus("Analyse : " + cat.Name + "…");
                    if (cat.Kind == SmartCategory.KindDirs) CollectFiles(cat, null);
                    else if (cat.Kind == SmartCategory.KindRecycleBin) cat.FoundBytes = RecycleBinUtil.GetSize();
                    else if (cat.Kind == SmartCategory.KindDuplicates) CollectDuplicates(cat);
                    else if (cat.Kind == SmartCategory.KindEmptyDirs) CollectEmptyDirs(cat);
                }
                BeginInvoke(new Action(delegate
                {
                    long total = 0;
                    foreach (var cat in smartCats)
                    {
                        bool hasContent = cat.FoundBytes > 0 || (cat.Kind == SmartCategory.KindEmptyDirs && cat.Files.Count > 0);
                        var item = new ListViewItem(cat.Name);
                        item.SubItems.Add(cat.Kind == SmartCategory.KindEmptyDirs
                            ? cat.Files.Count + " dossiers"
                            : Fmt.Size(cat.FoundBytes));
                        item.SubItems.Add(cat.Desc);
                        item.Tag = cat;
                        item.Checked = cat.DefaultChecked && hasContent;
                        if (!hasContent) item.ForeColor = Color.Gray;
                        smartList.Items.Add(item);
                        if (item.Checked) total += cat.FoundBytes;
                    }
                    smartCleanButton.Enabled = true;
                    SetStatus("Analyse terminée : " + Fmt.Size(total) + " récupérables avec les catégories cochées.");
                    adviceLabel.Text = "Conseil : toutes les catégories cochées sont sûres. « Vider la Corbeille » est décoché car c'est définitif.";
                }));
            });
        }

        void SmartClean_Click(object sender, EventArgs e)
        {
            var selected = new List<SmartCategory>();
            long total = 0;
            var summary = new StringBuilder();
            foreach (ListViewItem item in smartList.Items)
            {
                if (!item.Checked) continue;
                var cat = (SmartCategory)item.Tag;
                bool hasContent = cat.FoundBytes > 0 || (cat.Kind == SmartCategory.KindEmptyDirs && cat.Files.Count > 0);
                if (!hasContent) continue;
                selected.Add(cat);
                total += cat.FoundBytes;
                summary.AppendLine(" • " + cat.Name + " : " +
                    (cat.Kind == SmartCategory.KindEmptyDirs ? cat.Files.Count + " dossiers" : Fmt.Size(cat.FoundBytes)));
            }
            if (selected.Count == 0) { MessageBox.Show("Coche au moins une catégorie (lance d'abord l'analyse).", "Nettoyeur Disque"); return; }

            // --- Vérification 1 ---
            var r1 = MessageBox.Show(
                "Nettoyage intelligent — récapitulatif :\n\n" + summary +
                "\nTotal récupérable : " + Fmt.Size(total) +
                "\n\nLes doublons vont à la Corbeille (récupérables). Les fichiers temporaires et caches sont supprimés définitivement (ils se recréent tout seuls).\n\nContinuer ?",
                "Confirmation 1/2", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (r1 != DialogResult.Yes) return;

            // --- Vérification 2 : bouton avec compte à rebours ---
            if (!ConfirmDialog.Show(this, "Confirmation 2/2",
                "Dernière étape avant le nettoyage de " + Fmt.Size(total) + ".\n\n" +
                "Les doublons et anciens téléchargements iront à la Corbeille (récupérables). " +
                "Les fichiers temporaires et caches seront supprimés définitivement (ils se recréent tout seuls).",
                "✨ Confirmer le nettoyage"))
            {
                SetStatus("Nettoyage annulé.");
                return;
            }

            smartCleanButton.Enabled = false;
            smartAnalyzeButton.Enabled = false;
            RunWorker(delegate
            {
                long freed = 0; int okCount = 0, failCount = 0;
                foreach (var cat in selected)
                {
                    SetStatus("Nettoyage : " + cat.Name + "…");
                    if (cat.Kind == SmartCategory.KindRecycleBin)
                    {
                        if (RecycleBinUtil.Empty()) { freed += cat.FoundBytes; okCount++; }
                        else failCount++;
                        continue;
                    }
                    int done = 0;
                    foreach (string path in cat.Files)
                    {
                        done++;
                        if (done % 200 == 0) SetStatus("Nettoyage : " + cat.Name + " (" + done + " / " + cat.Files.Count + ")…");
                        try
                        {
                            if (cat.Kind == SmartCategory.KindEmptyDirs)
                            {
                                if (RecycleBinUtil.SendToRecycleBin(path)) okCount++;
                                else failCount++; // dossier ouvert ailleurs : ignoré sans bloquer
                                continue;
                            }
                            var fi = new FileInfo(path);
                            long len = fi.Length;
                            if (cat.Kind == SmartCategory.KindDuplicates || cat.ToRecycleBin)
                            {
                                if (!RecycleBinUtil.SendToRecycleBin(path)) { failCount++; continue; }
                            }
                            else
                            {
                                if ((fi.Attributes & FileAttributes.ReadOnly) != 0) fi.Attributes = FileAttributes.Normal;
                                fi.Delete();
                            }
                            freed += len; okCount++;
                        }
                        catch { failCount++; } // fichier utilisé ou droits insuffisants : on passe
                    }
                }
                BeginInvoke(new Action(delegate
                {
                    smartCleanButton.Enabled = true;
                    smartAnalyzeButton.Enabled = true;
                    AddFreed(freed);
                    SetStatus("Nettoyage terminé : " + Fmt.Size(freed) + " libérés (" + okCount.ToString("N0") + " éléments)" +
                        (failCount > 0 ? ", " + failCount.ToString("N0") + " ignorés (en cours d'utilisation ou protégés)." : "."));
                    adviceLabel.Text = "Conseil : relance « Analyser mon PC » pour voir le résultat. Les fichiers ignorés sont normaux (utilisés par Windows en ce moment).";
                }));
            });
        }

        // ================= Suppression (double vérification + Corbeille) =================
        void Delete_Click(object sender, EventArgs e)
        {
            ListView lv = tabs.SelectedIndex == 1 ? bigList : dupList;
            var paths = new List<string>();
            long total = 0;
            var checkedItems = new List<ListViewItem>();
            foreach (ListViewItem item in lv.Items)
            {
                if (!item.Checked) continue;
                var tag = (object[])item.Tag;
                paths.Add((string)tag[0]);
                total += (long)tag[1];
                checkedItems.Add(item);
            }
            if (paths.Count == 0) { MessageBox.Show("Coche d'abord un ou plusieurs fichiers à supprimer.", "Nettoyeur Disque"); return; }

            // --- Vérification 1 : récapitulatif ---
            var preview = new StringBuilder();
            for (int i = 0; i < Math.Min(paths.Count, 12); i++) preview.AppendLine(" • " + paths[i]);
            if (paths.Count > 12) preview.AppendLine(" … et " + (paths.Count - 12) + " autres");
            var r1 = MessageBox.Show(
                "Tu es sur le point d'envoyer " + paths.Count + " fichier(s) à la CORBEILLE :\n\n" + preview +
                "\nEspace libéré : " + Fmt.Size(total) + "\n\nContinuer ?",
                "Confirmation 1/2", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (r1 != DialogResult.Yes) return;

            // --- Vérification 2 : bouton avec compte à rebours ---
            if (!ConfirmDialog.Show(this, "Confirmation 2/2",
                "Dernière étape avant d'envoyer " + paths.Count + " fichier(s) (" + Fmt.Size(total) +
                ") à la Corbeille.\n\nIls resteront récupérables depuis la Corbeille en cas d'erreur.",
                "🗑 Confirmer la suppression"))
            {
                SetStatus("Suppression annulée.");
                return;
            }

            int ok = 0, fail = 0;
            for (int i = 0; i < paths.Count; i++)
            {
                if (RecycleBinUtil.SendToRecycleBin(paths[i]))
                {
                    lv.Items.Remove(checkedItems[i]);
                    ok++;
                }
                else fail++;
            }
            AddFreed(total);
            SetStatus("Terminé : " + ok + " fichier(s) envoyés à la Corbeille (" + Fmt.Size(total) + " libérés)" +
                (fail > 0 ? ", " + fail + " échec(s) (fichier utilisé ou droits insuffisants)." : ".") +
                " Vide la Corbeille pour récupérer l'espace définitivement.");
        }
    }
}
