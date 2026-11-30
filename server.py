# Часть 1 (server.py): Импорты, HWID компьютера, проверка HMAC-ключей, реестр и очередь ФМ
import os, csv, json, time, uuid, sqlite3, threading, subprocess, socket, ipaddress, hashlib, hmac, winreg
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
from flask import Flask, request, jsonify, send_file
import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
app = Flask(__name__)
DB_PATH = "branch_rmm.db"; REG_PATH = r"Software\BranchRMM"
SECRET_SALT = b"ChangeMe_Demo_Secret_Salt_2026!"
FS_CACHE = {}; FAST_TASKS = {}; FAST_UNTIL = {}
def hash_pwd(p): return hashlib.sha256(p.encode("utf-8")).hexdigest()
def get_hwid():
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography")
        mg, _ = winreg.QueryValueEx(k, "MachineGuid"); winreg.CloseKey(k)
    except Exception: mg = str(uuid.getnode())
    return hashlib.sha256(f"{mg}:{uuid.getnode()}".encode()).hexdigest()[:8].upper()
def verify_key(key_str, hwid):
    parts = key_str.strip().upper().split("-")
    if len(parts) != 4 or parts[0] != "RMM" or parts[1] not in ("30", "365"): return 0
    exp_sig = hmac.new(SECRET_SALT, f"{hwid}:{parts[1]}:{parts[2]}".encode(), hashlib.sha256).hexdigest()[:6].upper()
    return int(parts[1]) if hmac.compare_digest(parts[3], exp_sig) else 0
def reg_get(name, default=None):
    try:
        k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, REG_PATH)
        try: val, _ = winreg.QueryValueEx(k, name)
        except FileNotFoundError:
            val = default
            if val is not None: winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(val))
        winreg.CloseKey(k); return val
    except Exception: return default
def reg_set(name, val):
    k = winreg.CreateKey(winreg.HKEY_CURRENT_USER, REG_PATH); winreg.SetValueEx(k, name, 0, winreg.REG_SZ, str(val)); winreg.CloseKey(k)
def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=15.0); conn.row_factory = sqlite3.Row; conn.execute("PRAGMA journal_mode=WAL;"); return conn



# Часть 2 (server.py): API времени, быстрого опроса, отчетов, консоли и ФМ
def init_db():
    c = get_db()
    c.execute("CREATE TABLE IF NOT EXISTS hosts (hostname TEXT PRIMARY KEY, mac TEXT, ip TEXT, username TEXT, last_seen TEXT, telemetry_json TEXT)")
    c.execute("CREATE TABLE IF NOT EXISTS cmds (id INTEGER PRIMARY KEY AUTOINCREMENT, mac TEXT, cmd TEXT, output TEXT, status TEXT DEFAULT 'WAIT')")
    c.commit(); c.close()

@app.route("/api/time")
def api_time():
    n = datetime.utcnow()
    return jsonify({"year": n.year, "month": n.month, "day": n.day, "hour": n.hour, "minute": n.minute, "second": n.second, "timestamp": time.time()})
@app.route("/api/fast_poll/<mac>")
def api_fast_poll(mac):
    m = mac.lower(); tasks = FAST_TASKS.pop(m, [])
    return jsonify({"fast": time.time() < FAST_UNTIL.get(m, 0), "tasks": tasks})
@app.route("/api/report", methods=["POST"])
def api_report():
    d = request.json or {}; hname = d.get("hostname"); mac = d.get("mac", ""); cmd_row = None
    if hname:
        c = get_db(); c.execute("INSERT OR REPLACE INTO hosts VALUES (?,?,?,?,?,?)", (hname, mac, d.get("ip"), d.get("username"), datetime.now().strftime("%Y-%m-%d %H:%M:%S"), json.dumps(d, ensure_ascii=False)))
        cmd_row = c.execute("SELECT id, cmd FROM cmds WHERE LOWER(mac)=LOWER(?) AND status='WAIT' ORDER BY id LIMIT 1", (mac,)).fetchone()
        if cmd_row: c.execute("UPDATE cmds SET status='SENT' WHERE id=?", (cmd_row["id"],))
        c.commit(); c.close()
    return jsonify({"status": "ok", "cmd_id": cmd_row["id"] if cmd_row else 0, "cmd": cmd_row["cmd"] if cmd_row else "", "fast": time.time() < FAST_UNTIL.get(mac.lower(), 0)})
@app.route("/api/cmd_res", methods=["POST"])
def api_cmd_res():
    d = request.json or {}; c = get_db()
    c.execute("UPDATE cmds SET output=?, status='DONE' WHERE id=?", (d.get("output", ""), d.get("cmd_id", 0))); c.commit(); c.close(); return jsonify({"status": "ok"})
@app.route("/api/fs_res", methods=["POST"])
def api_fs_res():
    d = request.json or {}; rid = str(d.get("req_id", ""))
    if rid: FS_CACHE[rid] = d; FS_CACHE[rid]["done"] = True
    return jsonify({"status": "ok"})
@app.route("/api/fs_up/<req_id>", methods=["POST"])
def api_fs_up(req_id):
    f = request.files.get("file"); save_to = FS_CACHE.get(req_id, {}).get("save_to")
    if f and save_to: f.save(save_to); FS_CACHE[req_id]["done"] = True
    return jsonify({"status": "ok"})

# Часть 3 (server.py): Главное окно с постоянной кнопкой «🔑 Пароль / Ключ» и двумя списками
@app.route("/api/fs_down/<req_id>")
def api_fs_down(req_id):
    src = FS_CACHE.get(req_id, {}).get("src_path")
    return send_file(src, as_attachment=True) if src and os.path.exists(src) else ("", 404)
class ServerGUI:
    def __init__(self, root, mode="ADMIN", days_left=0):
        self.root = root; self.mode = mode; self.is_demo = (mode == "DEMO"); self.demo_end = time.monotonic() + 900
        badge = " [ДЕМО: 15 МИН / ПРОСМОТР]" if self.is_demo else (f" [СОПРОВОЖДЕНИЕ: {days_left} дн.]" if mode == "SUB" else " [АДМИНИСТРАТОР]")
        self.root.title("RMM Центр управления сетью" + badge); self.root.geometry("1350x740")
        self.sel_mac = None; self.ping_cache = {}; self.discovered_ips = set()
        top = ttk.Frame(root, padding=6); top.pack(fill="x")
        ttk.Label(top, text="🔍 Поиск:").pack(side="left")
        self.q_var = tk.StringVar(); self.q_var.trace_add("write", lambda *a: self.refresh_list())
        ttk.Entry(top, textvariable=self.q_var, width=25).pack(side="left", padx=5)
        self.lbl_stat = ttk.Label(top, text="В сети: 0", font=("Segoe UI", 10, "bold")); self.lbl_stat.pack(side="left", padx=12)
        ttk.Button(top, text="🔑 Пароль / Ключ", command=self.change_password).pack(side="right", padx=3)
        if not self.is_demo:
            ttk.Button(top, text="📥 Экспорт CSV", command=self.export_csv).pack(side="right", padx=3)
            ttk.Button(top, text="🗑️ Удалить ПК", command=self.delete_host).pack(side="right", padx=3)
        ttk.Button(top, text="🔄 Обновить", command=self.ping_all_async).pack(side="right", padx=3)
        paned = ttk.PanedWindow(root, orient="horizontal"); paned.pack(fill="both", expand=True, padx=6, pady=6)
        l_pan = ttk.PanedWindow(paned, orient="horizontal", width=560); paned.add(l_pan, weight=1)
        f_pg = ttk.LabelFrame(l_pan, text="🌐 Все IP в сети (без агента)"); l_pan.add(f_pg, weight=1)
        self.tree_ping = self.make_host_tree(f_pg, compact=True); self.tree_ping.bind("<<TreeviewSelect>>", lambda e: self.on_select(self.tree_ping, self.tree))
        f_ag = ttk.LabelFrame(l_pan, text="🖥️ Станции с агентом"); l_pan.add(f_ag, weight=2)
        self.tree = self.make_host_tree(f_ag, compact=False); self.tree.bind("<<TreeviewSelect>>", lambda e: self.on_select(self.tree, self.tree_ping))
        self.nb = ttk.Notebook(paned); paned.add(self.nb, weight=2)
        self.txt_hw = self.add_text_tab("💾 Железо, USB, AV и Сеть")
        self.tv_proc = self.add_table_tab("⚙️ Программы", [("pid", "PID", 60), ("name", "Процесс", 220), ("ram", "RAM МБ", 80)])



# Часть 4 (server.py): Вкладки сети, консоли и файловый менеджер с прогресс-баром внизу
        self.tv_web = self.add_table_tab("🌐 Веб (80/443/8080)", [("proc", "Программа", 180), ("remote", "Удаленный IP:Порт", 220)])
        self.tv_out = self.add_table_tab("📤 Исходящий IP", [("proc", "Программа", 180), ("remote", "Куда (IP:Порт)", 220)])
        self.tv_in = self.add_table_tab("📥 Входящий IP", [("proc", "Программа", 150), ("lport", "Порт", 70), ("remote", "Режим / От кого", 180)])
        f_cmd = ttk.Frame(self.nb); self.nb.add(f_cmd, text="💻 Удалённая консоль")
        bar = ttk.Frame(f_cmd, padding=4); bar.pack(fill="x")
        self.cmd_var = tk.StringVar(value="w32tm /resync /force")
        ttk.Entry(bar, textvariable=self.cmd_var).pack(side="left", fill="x", expand=True, padx=4)
        ttk.Button(bar, text="▶ Выполнить", command=self.exec_remote).pack(side="left", padx=2)
        ttk.Button(bar, text="🕒 Задать время сервера", command=self.sync_remote_time).pack(side="left", padx=2)
        self.txt_out = tk.Text(f_cmd, font=("Consolas", 10), bg="#0d1117", fg="#58a6ff"); self.txt_out.pack(fill="both", expand=True)
        self.f_fm = ttk.Frame(self.nb); self.nb.add(self.f_fm, text="📂 Файловый менеджер")
        self.nb.bind("<<NotebookTabChanged>>", self.on_tab_change)
        f_top = ttk.Frame(self.f_fm, padding=4); f_top.pack(fill="x")
        ttk.Button(f_top, text="Копировать ➔", command=self.fm_upload).pack(side="left", padx=3)
        ttk.Button(f_top, text="⬅ Скачать", command=self.fm_download).pack(side="left", padx=3)
        ttk.Button(f_top, text="📁 Папка (Удал.)", command=self.fm_mkdir).pack(side="left", padx=3)
        ttk.Button(f_top, text="🗑️ Удалить (Удал.)", command=self.fm_del).pack(side="left", padx=3)
        fm_pan = ttk.PanedWindow(self.f_fm, orient="horizontal"); fm_pan.pack(fill="both", expand=True)
        p_loc = ttk.Frame(fm_pan); fm_pan.add(p_loc, weight=1); self.loc_path = tk.StringVar(value="D:\\")
        b_loc = ttk.Frame(p_loc); b_loc.pack(fill="x", padx=2, pady=2)
        cb_l = ttk.Combobox(b_loc, values=["C:\\", "D:\\", "E:\\", "F:\\"], width=4, state="readonly"); cb_l.set("D:\\"); cb_l.pack(side="left")
        cb_l.bind("<<ComboboxSelected>>", lambda e: self.fm_loc_load(cb_l.get()))
        ttk.Entry(b_loc, textvariable=self.loc_path).pack(side="left", fill="x", expand=True, padx=2)
        ttk.Button(b_loc, text="Обзор", command=self.fm_loc_browse).pack(side="left")
        self.tv_loc = self.add_table_tab(None, [("name", "Локальный файл", 210), ("size", "Размер", 80)], parent=p_loc)
        self.tv_loc.bind("<Double-1>", self.fm_loc_dbl); self.fm_loc_load("D:\\")
        p_rem = ttk.Frame(fm_pan); fm_pan.add(p_rem, weight=1); self.rem_path = tk.StringVar(value="C:\\")
        b_rem = ttk.Frame(p_rem); b_rem.pack(fill="x", padx=2, pady=2)
        cb_r = ttk.Combobox(b_rem, values=["C:\\", "D:\\", "E:\\", "F:\\"], width=4, state="readonly"); cb_r.set("C:\\"); cb_r.pack(side="left")
        cb_r.bind("<<ComboboxSelected>>", lambda e: self.fm_rem_load(cb_r.get()))
        ttk.Entry(b_rem, textvariable=self.rem_path).pack(side="left", fill="x", expand=True, padx=2)
        ttk.Button(b_rem, text="Открыть", command=lambda: self.fm_rem_load(self.rem_path.get())).pack(side="left")
        self.tv_rem = self.add_table_tab(None, [("name", "Удалённый файл", 210), ("size", "Размер", 80)], parent=p_rem)
        self.tv_rem.bind("<Double-1>", self.fm_rem_dbl)
        self.f_pb = ttk.Frame(self.f_fm, padding=3); self.lbl_pb = ttk.Label(self.f_pb, text=""); self.lbl_pb.pack(side="left", padx=4)
        self.pb = ttk.Progressbar(self.f_pb, mode="indeterminate", length=260); self.pb.pack(side="right", fill="x", expand=True, padx=4)
        self.refresh_list(); self.auto_loop()



# Часть 5 (server.py): Вспомогательные таблицы, сканер подсети и пинг
    def add_text_tab(self, title):
        f = ttk.Frame(self.nb); self.nb.add(f, text=title)
        t = tk.Text(f, font=("Consolas", 10), wrap="word", bg="#1e1e1e", fg="#e0e0e0"); t.pack(fill="both", expand=True); return t

    def add_table_tab(self, title, cols, parent=None):
        f = parent if parent else ttk.Frame(self.nb)
        if title: self.nb.add(f, text=title)
        tv = ttk.Treeview(f, columns=[c[0] for c in cols], show="headings")
        for cid, cname, w in cols: tv.heading(cid, text=cname); tv.column(cid, width=w)
        tv.pack(fill="both", expand=True); return tv

    def get_subnet_ips(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]; s.close()
            return [str(ip) for ip in ipaddress.IPv4Network(f"{local_ip}/24", strict=False).hosts()]
        except Exception: return []

    def auto_loop(self):
        self.ping_all_async(); self.root.after(20000, self.auto_loop)

    def ping_all_async(self):
        c = get_db(); db_ips = [r["ip"] for r in c.execute("SELECT DISTINCT ip FROM hosts").fetchall()]; c.close()
        targets = list(set(db_ips + self.get_subnet_ips()))
        def chk(ip): return ip, subprocess.run(["ping", "-n", "1", "-w", "350", ip], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=0x08000000).returncode == 0
        def run():
            active = set()
            with ThreadPoolExecutor(max_workers=50) as ex:
                for ip, ok in ex.map(chk, targets): self.ping_cache[ip] = ok; active.add(ip) if ok else None
            self.discovered_ips = active; self.root.after(0, self.refresh_list)


# Часть 6 (server.py): Построение двух колонок (все IP / агенты), вывод списков и выбор хоста
        threading.Thread(target=run, daemon=True).start()
    def make_host_tree(self, parent, compact=False):
        cols = [("st", "Статус", 55), ("ip", "IP-адрес", 105)] if compact else [("st", "Статус", 75), ("pc", "Имя ПК", 95), ("ip", "IP-адрес", 95), ("usr", "Пользователь", 110)]
        tv = ttk.Treeview(parent, columns=[c[0] for c in cols], show="headings")
        for col, txt, w in cols: tv.heading(col, text=txt); tv.column(col, width=w)
        tv.tag_configure("online", background="#d4edda", foreground="#155724")
        tv.tag_configure("no_agent", background="#fff3cd", foreground="#856404")
        tv.tag_configure("offline", background="#f8d7da", foreground="#721c24")
        tv.tag_configure("plain", background="#ffffff", foreground="#000000")
        tv.pack(fill="both", expand=True); return tv
    def refresh_list(self):
        q = self.q_var.get().lower(); c = get_db(); rows = c.execute("SELECT * FROM hosts").fetchall(); c.close()
        self.tree.delete(*self.tree.get_children()); self.tree_ping.delete(*self.tree_ping.get_children())
        on = 0; now = datetime.now(); agent_ips = set(); ag_list, pg_list = [], []
        for r in rows:
            agent_ips.add(r["ip"])
            ag_ok = (now - datetime.strptime(r["last_seen"], "%Y-%m-%d %H:%M:%S")).total_seconds() < 65
            pg_ok = self.ping_cache.get(r["ip"], ag_ok)
            st_txt, tag, on = ("ON", "online", on + 1) if (ag_ok and pg_ok) else (("NO AGENT", "no_agent", on) if pg_ok else ("OFF", "offline", on))
            st = ("⚠️ " if json.loads(r["telemetry_json"]).get("has_error") else "") + st_txt
            if q in f"{r['hostname']} {r['ip']} {r['mac']} {r['username']}".lower(): ag_list.append((r["ip"], r["mac"], (st, r["hostname"], r["ip"], r["username"]), tag))
        for ip in self.discovered_ips:
            if ip not in agent_ips:
                on += 1
                if q in f"{ip} ping".lower(): pg_list.append((ip, f"IP_{ip}", ("PING", ip), "plain"))
        ip_k = lambda x: tuple(int(p) for p in x[0].split('.')) if x[0] and '.' in x[0] else (0,)
        for _, iid, vals, tag in sorted(pg_list, key=ip_k): self.tree_ping.insert("", "end", iid=iid, values=vals, tags=(tag,))
        for _, iid, vals, tag in sorted(ag_list, key=ip_k): self.tree.insert("", "end", iid=iid, values=vals, tags=(tag,))
        self.lbl_stat.config(text=f"В сети: {on} / Агентов: {len(rows)}")
        for tv in (self.tree, self.tree_ping):
            if self.sel_mac and tv.exists(self.sel_mac): tv.selection_set(self.sel_mac); self.load_details(self.sel_mac)
    def on_select(self, src_tv, other_tv):
        sel = src_tv.selection()
        if sel:
            other_tv.selection_remove(other_tv.selection())
            if sel[0] != self.sel_mac:
                self.sel_mac = sel[0]; self.tv_rem.delete(*self.tv_rem.get_children()); self.rem_path.set("C:\\")
                self.load_details(self.sel_mac)
                if self.nb.select() == str(self.f_fm) and not self.sel_mac.startswith("IP_"): self.fm_rem_load("C:\\")
    def load_details(self, mac):
        self.txt_hw.delete("1.0", "end")
        for tv in (self.tv_proc, self.tv_web, self.tv_out, self.tv_in): tv.delete(*tv.get_children())



# Часть 7 (server.py): Вывод телеметрии, удаление ПК и удалённая консоль (без заявок)
        if mac.startswith("IP_"):
            self.txt_hw.insert("end", f"IP-адрес: {mac[3:]}\nСтатус: Доступен (ICMP Ping OK)\n\nАгент RMM не установлен."); return
        c = get_db(); r = c.execute("SELECT * FROM hosts WHERE mac=?", (mac,)).fetchone(); c.close()
        if not r: return
        d = json.loads(r["telemetry_json"])
        self.txt_hw.insert("end", f"ПК: {r['hostname']} | IP: {r['ip']} | MAC: {mac}\nПользователь: {r['username']} | Отклик: {r['last_seen']}\nCPU: {d.get('cpu_model')} ({d.get('cpu_percent')}%)\nRAM: {d.get('ram_used')}/{d.get('ram_total')} ГБ | Uptime: {d.get('uptime')}\nПлата: {d.get('board_info')}\nUSB: {d.get('usb_policy')} ({d.get('usb_devices')})\n{d.get('av_status')}\n\nДИСКИ:\n{d.get('disks_info')}\n\nДИАГНОСТИКА:\n{d.get('diag_report')}")
        for tv, key, keys in [(self.tv_proc, "processes", ("pid", "name", "ram")), (self.tv_web, "net_web", ("proc", "remote")), (self.tv_out, "net_out", ("proc", "remote")), (self.tv_in, "net_in", ("proc", "lport", "remote"))]:
            [tv.insert("", "end", values=[x.get(k, "") for k in keys]) for x in d.get(key, [])]
    def delete_host(self):
        if not self.sel_mac or self.sel_mac.startswith("IP_"): return messagebox.showinfo("Инфо", "Можно удалить только ПК с агентом.")
        if messagebox.askyesno("Удаление", "Удалить выбранный ПК из базы?"):
            c = get_db(); c.execute("DELETE FROM hosts WHERE mac=?", (self.sel_mac,)); c.commit(); c.close()
            self.sel_mac = None; self.txt_hw.delete("1.0", "end"); self.refresh_list()
    def sync_remote_time(self):
        self.cmd_var.set(f"Set-Date -Date '{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}'"); self.exec_remote()
    def exec_remote(self):
        if not self.sel_mac or self.sel_mac.startswith("IP_"): return messagebox.showwarning("Внимание", "Выберите ПК с агентом!")
        pc = self.tree.item(self.sel_mac, "values")[1]; cmd = self.cmd_var.get().strip()
        c = get_db(); cur = c.execute("INSERT INTO cmds (mac, cmd) VALUES (?,?)", (self.sel_mac, cmd)); cid = cur.lastrowid; c.commit(); c.close()
        self.txt_out.insert("end", f"\n[{pc}] > {cmd} (ожидание...)\n"); self.txt_out.see("end")
        def wait_res():


# Часть 8 (server.py): Локальный ФМ с обзором, исправленный двойной клик и отправка задач
            for _ in range(35):
                time.sleep(2); c = get_db(); r = c.execute("SELECT output, status FROM cmds WHERE id=?", (cid,)).fetchone(); c.close()
                if r and r["status"] == "DONE": self.root.after(0, lambda o=r["output"]: (self.txt_out.insert("end", o + "\n"), self.txt_out.see("end"))); return
        threading.Thread(target=wait_res, daemon=True).start()
    def on_tab_change(self, e):
        if self.nb.select() == str(self.f_fm) and self.sel_mac and not self.sel_mac.startswith("IP_"):
            FAST_UNTIL[self.sel_mac.lower()] = time.time() + 180
            self.fm_rem_load(self.rem_path.get() or "C:\\")
    def fm_loc_browse(self):
        d = filedialog.askdirectory(initialdir=self.loc_path.get())
        if d: self.fm_loc_load(os.path.normpath(d))
    def fm_loc_load(self, path):
        try:
            items = os.listdir(path); self.loc_path.set(path); self.tv_loc.delete(*self.tv_loc.get_children())
            if os.path.dirname(path) != path: self.tv_loc.insert("", "end", values=("[..]", "<DIR>"))
            for x in sorted(items, key=lambda n: (not os.path.isdir(os.path.join(path, n)), n.lower())):
                fp = os.path.join(path, x); is_d = os.path.isdir(fp)
                self.tv_loc.insert("", "end", values=(f"[{x}]" if is_d else x, "<DIR>" if is_d else f"{os.path.getsize(fp)//1024} КБ"))
        except Exception as e: messagebox.showerror("Ошибка", str(e))
    def fm_loc_dbl(self, e):
        sel = self.tv_loc.selection(); name = self.tv_loc.item(sel[0], "values")[0] if sel else ""; cur = self.loc_path.get()
        if name == "[..]": self.fm_loc_load(os.path.dirname(cur.rstrip("\\")) or cur[:3])
        elif name.startswith("["): self.fm_loc_load(os.path.join(cur, name[1:-1]))
    def fm_send_task(self, payload):
        if not self.sel_mac or self.sel_mac.startswith("IP_"): return None
        m = self.sel_mac.lower(); FAST_UNTIL[m] = time.time() + 180
        rid = str(int(time.time() * 1000000)); FS_CACHE[rid] = payload; cmd_str = f"__FS__:{rid}:{json.dumps(payload, ensure_ascii=False)}"
        FAST_TASKS.setdefault(m, []).append(cmd_str)
        c = get_db(); cur = c.execute("INSERT INTO cmds (mac, cmd) VALUES (?,?)", (self.sel_mac, cmd_str)); cid = cur.lastrowid; c.commit(); c.close()
        for _ in range(120):
            time.sleep(0.15)
            if FS_CACHE.get(rid, {}).get("done"):
                c = get_db(); c.execute("DELETE FROM cmds WHERE id=?", (cid,)); c.commit(); c.close()
                return FS_CACHE.pop(rid)
        return None


# Часть 9 (server.py): Удалённый ФМ с прогресс-баром передачи (как в Ammyy Admin)
    def fm_pb_set(self, msg, active=True):
        if active: self.f_pb.pack(fill="x", side="bottom"); self.lbl_pb.config(text=msg); self.pb.start(12)
        else: self.pb.stop(); self.lbl_pb.config(text=msg); self.root.after(1800, self.f_pb.pack_forget)
    def fm_rem_load(self, path):
        def run():
            res = self.fm_send_task({"act": "list", "path": path})
            if not res or res.get("err"): return self.root.after(0, lambda: messagebox.showerror("Ошибка ФМ", res.get("err", "Нет ответа") if res else "Таймаут агента"))
            def draw():
                self.rem_path.set(res["path"]); self.tv_rem.delete(*self.tv_rem.get_children())
                if os.path.dirname(res["path"]) != res["path"]: self.tv_rem.insert("", "end", values=("[..]", "<DIR>"))
                for x in res["items"]: self.tv_rem.insert("", "end", values=(f"[{x['n']}]" if x["d"] else x["n"], "<DIR>" if x["d"] else f"{x['s']//1024} КБ"))
            self.root.after(0, draw)
        threading.Thread(target=run, daemon=True).start()
    def fm_rem_dbl(self, e):
        sel = self.tv_rem.selection(); name = self.tv_rem.item(sel[0], "values")[0] if sel else ""; cur = self.rem_path.get()
        if name == "[..]": self.fm_rem_load(os.path.dirname(cur.rstrip("\\")) or cur[:3])
        elif name.startswith("["): self.fm_rem_load(os.path.join(cur, name[1:-1]))
    def fm_download(self):
        sel = self.tv_rem.selection(); fn = self.tv_rem.item(sel[0], "values")[0] if sel else "["
        if not fn.startswith("["):
            self.fm_pb_set(f"⬅ Скачивание: {fn}...", True)
            def go():
                r = self.fm_send_task({"act": "up", "path": os.path.join(self.rem_path.get(), fn), "save_to": os.path.join(self.loc_path.get(), fn)})
                self.root.after(0, lambda: (self.fm_pb_set(f"Ошибка: {r['err']}" if (r and r.get("err")) else f"Скачано ✔: {fn}", False), self.fm_loc_load(self.loc_path.get())))
            threading.Thread(target=go, daemon=True).start()
    def fm_upload(self):
        sel = self.tv_loc.selection(); fn = self.tv_loc.item(sel[0], "values")[0] if sel else "["
        if not fn.startswith("["):
            self.fm_pb_set(f"➔ Копирование: {fn}...", True)
            def go():
                r = self.fm_send_task({"act": "down", "path": os.path.join(self.rem_path.get(), fn), "src_path": os.path.join(self.loc_path.get(), fn)})
                self.root.after(0, lambda: (self.fm_pb_set(f"Ошибка: {r['err']}" if (r and r.get("err")) else f"Скопировано ✔: {fn}", False), self.fm_rem_load(self.rem_path.get())))
            threading.Thread(target=go, daemon=True).start()


# Часть 10 (server.py): Операции ФМ, экспорт CSV, смена режима/пароля, окно входа и запуск
    def fm_mkdir(self):
        n = tk.simpledialog.askstring("Новая папка", "Имя папки:", parent=self.root)
        if n: threading.Thread(target=lambda: (self.fm_send_task({"act": "mkdir", "path": os.path.join(self.rem_path.get(), n)}), self.fm_rem_load(self.rem_path.get())), daemon=True).start()
    def fm_del(self):
        sel = self.tv_rem.selection()
        if sel and messagebox.askyesno("Удаление", "Удалить на удалённом ПК?"):
            raw = self.tv_rem.item(sel[0], "values")[0]; n = raw[1:-1] if raw.startswith("[") else raw
            def go():
                r = self.fm_send_task({"act": "del", "path": os.path.join(self.rem_path.get(), n)})
                if r and r.get("err"): self.root.after(0, lambda: messagebox.showerror("Ошибка удаления", r["err"]))
                else: self.fm_rem_load(self.rem_path.get())
            threading.Thread(target=go, daemon=True).start()
    def export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV Excel", "*.csv")])
        if not path: return
        c = get_db(); rows = c.execute("SELECT * FROM hosts ORDER BY ip").fetchall(); c.close()
        with open(path, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";"); w.writerow(["Имя ПК", "IP", "MAC", "Пользователь", "CPU", "RAM ГБ", "Диски", "USB", "Отклик"])
            for r in rows: d = json.loads(r["telemetry_json"]); w.writerow([r["hostname"], r["ip"], r["mac"], r["username"], d.get("cpu_model"), d.get("ram_total"), d.get("disks_info", "").replace("\n", " "), d.get("usb_policy"), r["last_seen"]])
        messagebox.showinfo("Готово", "Отчет успешно сохранен!")
    def change_password(self):
        if self.mode != "ADMIN":
            m, d = auth_dialog(self.root, force=True)
            self.mode = m; self.is_demo = (m == "DEMO")
            b = " [ДЕМО]" if self.is_demo else (f" [СОПРОВОЖДЕНИЕ: {d} дн.]" if m == "SUB" else " [АДМИНИСТРАТОР]")
            self.root.title("RMM Центр управления сетью" + b); return
        cur = simpledialog.askstring("Смена пароля", "Текущий универсальный пароль Admin:", show="*", parent=self.root)
        if cur is None or hash_pwd(cur) != reg_get("PwdHash", hash_pwd("Admin")): return messagebox.showerror("Ошибка", "Неверный пароль Admin!")
        n1 = simpledialog.askstring("Смена пароля", "Новый пароль Admin:", show="*", parent=self.root)
        if n1 and n1 == simpledialog.askstring("Смена пароля", "Повторите новый пароль:", show="*", parent=self.root):
            reg_set("PwdHash", hash_pwd(n1)); messagebox.showinfo("Готово", "Универсальный пароль изменён!")
    def check_demo_timer(self):
        if self.is_demo and time.monotonic() >= self.demo_end:
            messagebox.showwarning("Демо-сеанс", "Время демо-сеанса (15 мин) истекло."); self.root.destroy(); os._exit(0)
        if self.is_demo: self.root.after(5000, self.check_demo_timer)

def auth_dialog(root, force=False):
    hwid, now = get_hwid(), int(time.time()); exp, last_t = int(reg_get("ExpTs", 0)), int(reg_get("LastSeenTs", 0))
    if not force and exp > now >= last_t - 3600: reg_set("LastSeenTs", now); return "SUB", max(1, (exp - now) // 86400)
    h_adm, h_demo = reg_get("PwdHash", hash_pwd("Admin")), reg_get("DemoHash", hash_pwd("Demo"))
    res = [None]; dlg = tk.Toplevel(root); dlg.title("Авторизация Branch RMM"); dlg.geometry("390x185"); dlg.resizable(False, False)
    dlg.protocol("WM_DELETE_WINDOW", lambda: (dlg.destroy() if force else (root.destroy(), os._exit(0))))
    f1 = ttk.Frame(dlg, padding=8); f1.pack(fill="x"); ttk.Label(f1, text="Код ПК (HWID):").pack(side="left")
    e_hw = ttk.Entry(f1, width=14, font=("Consolas", 10, "bold")); e_hw.insert(0, hwid); e_hw.config(state="readonly"); e_hw.pack(side="left", padx=5)
    ttk.Button(f1, text="📋 Копировать", command=lambda: (dlg.clipboard_clear(), dlg.clipboard_append(hwid), messagebox.showinfo("Скопировано", f"HWID {hwid} скопирован!", parent=dlg))).pack(side="left")
    ttk.Label(dlg, text="Введите пароль (Admin / Demo) или ключ (RMM-...):").pack(anchor="w", padx=10)
    f2 = ttk.Frame(dlg, padding=8); f2.pack(fill="x"); pv = tk.StringVar(); ent = ttk.Entry(f2, textvariable=pv, show="*"); ent.pack(side="left", fill="x", expand=True); ent.focus()
    ttk.Button(f2, text="👁", width=3, command=lambda: ent.config(show="" if ent.cget("show") == "*" else "*")).pack(side="left", padx=3)
    def check(e=None):
        p = pv.get().strip(); h = hash_pwd(p); days = verify_key(p, hwid); used = json.loads(reg_get("UsedKeys", "[]"))
        if h == h_adm: res[0] = ("ADMIN", 0); dlg.destroy()
        elif h == h_demo: res[0] = ("DEMO", 0); dlg.destroy()
        elif days > 0 and h not in used:
            used.append(h); reg_set("UsedKeys", json.dumps(used)); ne = max(now, exp) + days * 86400
            reg_set("ExpTs", ne); reg_set("LastSeenTs", now); messagebox.showinfo("Активировано", f"Лицензия продлена на {days} дн.!", parent=dlg); res[0] = ("SUB", (ne - now) // 86400); dlg.destroy()
        else: messagebox.showerror("Ошибка", "Неверный пароль, ключ погашен или не подходит к этому ПК!", parent=dlg)
    ent.bind("<Return>", check); ttk.Button(dlg, text="✔ Войти / Активировать", command=check).pack(pady=6); root.wait_window(dlg); return res[0] or ("SUB", max(1, (exp - now) // 86400))

if __name__ == "__main__":
    root = tk.Tk(); root.withdraw(); mode, d_left = auth_dialog(root); root.deiconify(); init_db()
    threading.Thread(target=lambda: app.run(host="0.0.0.0", port=8080, threaded=True), daemon=True).start()
    gui = ServerGUI(root, mode=mode, days_left=d_left); gui.check_demo_timer(); root.mainloop()
