# Часть 1 (agent_full.py): Импорты, динамическое чтение конфигурации и активный пользователь
import os, sys, time, json, socket, struct, uuid, winreg, ctypes, shutil, subprocess, threading, psutil, requests
from ctypes import wintypes

os.environ["NO_PROXY"] = "*"
requests.utils.get_environ_proxies = lambda *a, **kw: {}
BASE_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
CONFIG_FILE = os.path.join(BASE_DIR, "agent_config.json")
DEFAULT_CFG = {"server_base_url": "http://127.0.0.1:8080", "gateway_ip": "127.0.0.1", "services": [{"name": "Почта", "url": "https://example.com"}]}

def load_cfg():
    if not os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "w", encoding="utf-8") as f: json.dump(DEFAULT_CFG, f, ensure_ascii=False, indent=4)
        return DEFAULT_CFG.copy()
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8-sig") as f: return json.load(f)
    except Exception: return DEFAULT_CFG.copy()

def run_ps(cmd):
    try: return subprocess.check_output(["powershell", "-NoProfile", "-Command", cmd], stderr=subprocess.DEVNULL, creationflags=0x08000000, timeout=8).decode("cp866", errors="ignore").strip()
    except Exception: return ""

def get_active_user():
    try:
        wts, sid = ctypes.windll.wtsapi32, ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF: return "Экран блокировки"
        def q(cls):
            buf, br = ctypes.c_void_p(), wintypes.DWORD()
            if wts.WTSQuerySessionInformationW(0, sid, cls, ctypes.byref(buf), ctypes.byref(br)):
                val = ctypes.wstring_at(buf); wts.WTSFreeMemory(buf); return val
            return ""
        u, d = q(5), q(7); return f"{d}\\{u}" if d and u else (u or os.environ.get("USERNAME", "SYSTEM"))
    except Exception: return "SYSTEM"



# Часть 2 (agent_full.py): Сеть, рабочая синхронизация времени и сбор железа/процессов
def get_net_info():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("8.8.8.8", 80)); ip, _ = s.getsockname(); s.close()
    except Exception: ip = socket.gethostbyname(socket.gethostname())
    mac = ":".join(f"{(uuid.getnode() >> e) & 0xff:02x}" for e in range(40, -1, -8)).upper()
    return ip, mac

class SYSTEMTIME(ctypes.Structure):
    _fields_ = [("wYear", wintypes.WORD), ("wMonth", wintypes.WORD), ("wDayOfWeek", wintypes.WORD), ("wDay", wintypes.WORD), ("wHour", wintypes.WORD), ("wMinute", wintypes.WORD), ("wSecond", wintypes.WORD), ("wMilliseconds", wintypes.WORD)]

def sync_time(url):
    try:
        t0 = time.time(); r = requests.get(f"{url}/api/time", timeout=3).json()
        diff = abs((r["timestamp"] + (time.time() - t0) / 2) - time.time())
        if diff <= 10: return f"Время в норме (разница {round(diff, 1)}с)"
        st = SYSTEMTIME(r["year"], r["month"], 0, r["day"], r["hour"], r["minute"], r["second"], 0)
        return "Время синхронизировано" if ctypes.windll.kernel32.SetSystemTime(ctypes.byref(st)) else f"⚠️ Ошибка времени ({round(diff)}с)"
    except Exception: return "Сервер времени недоступен"

def collect_hw():
    disks = run_ps("Get-PhysicalDisk | Select-Object FriendlyName, MediaType | Format-Table -HideTableHeaders")
    parts = [f"{p.device} {round(psutil.disk_usage(p.mountpoint).free/1024**3,1)}/{round(psutil.disk_usage(p.mountpoint).total/1024**3,1)}ГБ" for p in psutil.disk_partitions() if "fixed" in p.opts]
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\USBSTOR")
        val, _ = winreg.QueryValueEx(k, "Start"); winreg.CloseKey(k)
        usb_pol = "ЗАБЛОКИРОВАНЫ" if val == 4 else "Разрешены"
    except Exception: usb_pol = "Не определено"
    usb_dev = run_ps("Get-PnpDevice -PresentOnly | Where-Object {$_.InstanceId -match '^USB' -and $_.Class -in @('DiskDrive','WPD')} | Select-Object -ExpandProperty FriendlyName")
    av = run_ps("Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object -ExpandProperty displayName")
    return {"cpu_model": run_ps("(Get-CimInstance Win32_Processor).Name"), "board_info": run_ps("(Get-CimInstance Win32_BaseBoard).Product"), "disks_info": f"{disks}\n" + " | ".join(parts), "usb_policy": usb_pol, "usb_devices": usb_dev or "Нет", "av_status": f"AV: {av or 'Нет'}"}

# Часть 3 (agent_full.py): Процессы, файловый менеджер, быстрый поллинг 0.2с и цикл отчетов
def collect_net_proc():
    pmap, procs, web, out_c, in_c = {}, [], [], [], []
    for p in psutil.process_iter(["pid", "name", "memory_info"]):
        try:
            pmap[p.info["pid"]] = p.info["name"]; ram = round(p.info["memory_info"].rss / 1048576, 1)
            if ram > 20: procs.append({"pid": p.info["pid"], "name": p.info["name"], "ram": ram})
        except Exception: pass
    for c in psutil.net_connections(kind="inet"):
        try:
            pr, lp = pmap.get(c.pid, str(c.pid)), (c.laddr.port if c.laddr else 0)
            if c.status == "LISTEN": in_c.append({"proc": pr, "lport": lp, "remote": "LISTEN"})
            elif c.raddr and not c.raddr.ip.startswith("127."):
                rem = f"{c.raddr.ip}:{c.raddr.port}"
                (in_c if lp in {3389, 445, 5985} else (web if c.raddr.port in {80, 443, 8080} else out_c)).append({"proc": pr, "remote": rem} if lp not in {3389, 445, 5985} else {"proc": pr, "lport": lp, "remote": f"От {rem}"})
        except Exception: pass
    return sorted(procs, key=lambda x: x["ram"], reverse=True)[:25], web[:30], out_c[:30], in_c[:30]

def handle_fs(url, raw):
    _, rid, js = raw.split(":", 2); d = json.loads(js); act, p = d["act"], d["path"]
    try:
        if act == "list":
            it = sorted([{"n": x, "d": os.path.isdir(os.path.join(p, x)), "s": 0 if os.path.isdir(os.path.join(p, x)) else os.path.getsize(os.path.join(p, x))} for x in os.listdir(p)], key=lambda x: (not x["d"], x["n"].lower()))
            requests.post(f"{url}/api/fs_res", json={"req_id": rid, "done": True, "path": p, "items": it}, timeout=5)
        elif act == "up":
            with open(p, "rb") as f: requests.post(f"{url}/api/fs_up/{rid}", files={"file": f}, timeout=30)
        elif act == "down":
            with open(p, "wb") as f: f.write(requests.get(f"{url}/api/fs_down/{rid}", timeout=30).content)
            requests.post(f"{url}/api/fs_res", json={"req_id": rid, "done": True}, timeout=5)
        elif act == "mkdir": os.makedirs(p, exist_ok=True); requests.post(f"{url}/api/fs_res", json={"req_id": rid, "done": True}, timeout=5)
        elif act == "del": shutil.rmtree(p) if os.path.isdir(p) else os.remove(p); requests.post(f"{url}/api/fs_res", json={"req_id": rid, "done": True}, timeout=5)
    except Exception as e: requests.post(f"{url}/api/fs_res", json={"req_id": rid, "done": True, "err": str(e)}, timeout=5)


# Часть 4 (agent_full.py): Фоновый быстрый опрос 0.2с без задержек диска и главный цикл
FORCE_EVT = threading.Event()
def fast_worker():
    _, mac = get_net_info(); mac = mac.lower(); url = load_cfg()["server_base_url"]
    while True:
        try:
            r = requests.get(f"{url}/api/fast_poll/{mac}", timeout=2).json()
            for t in r.get("tasks", []):
                if t == "__FORCE_REPORT__": FORCE_EVT.set()
                elif t.startswith("__FS__:"): threading.Thread(target=handle_fs, args=(url, t), daemon=True).start()
            time.sleep(0.2 if r.get("fast") else 1.0)
        except Exception: time.sleep(1.5)

def main():
    hw = collect_hw(); threading.Thread(target=fast_worker, daemon=True).start()
    while True:
        try:
            cfg = load_cfg(); ip, mac = get_net_info(); mac = mac.lower()
            procs, web, out_c, in_c = collect_net_proc(); t_res = sync_time(cfg["server_base_url"])
            gw = subprocess.run(["ping", "-n", "1", "-w", "500", cfg["gateway_ip"]], stdout=subprocess.DEVNULL, creationflags=0x08000000).returncode == 0
            lines = [t_res, f"Шлюз ({cfg['gateway_ip']}): {'OK' if gw else '⚠️ НЕДОСТУПЕН'}"]
            for s in cfg.get("services", []):
                try: ok = requests.get(s["url"], timeout=3, verify=False).status_code < 500
                except Exception: ok = False
                lines.append(f"{s['name']}: {'OK' if ok else '⚠️ недоступен'}")
            rep = "\n".join(lines)
            pay = {"mac": mac, "hostname": socket.gethostname(), "ip": ip, "username": get_active_user(), "cpu_percent": psutil.cpu_percent(0.5), "ram_used": round(psutil.virtual_memory().used/1024**3, 1), "ram_total": round(psutil.virtual_memory().total/1024**3, 1), "uptime": f"{int((time.time()-psutil.boot_time())//3600)} ч.", "diag_report": rep, "has_error": ("⚠️" in rep), "processes": procs, "net_web": web, "net_out": out_c, "net_in": in_c, **hw}
            res = requests.post(f"{cfg['server_base_url']}/api/report", json=pay, timeout=4).json()
            if res.get("cmd_id") and res.get("cmd"):
                p = subprocess.run(["powershell", "-NoProfile", "-Command", res["cmd"]], capture_output=True, text=True, encoding="cp866", errors="ignore", creationflags=0x08000000, timeout=20)
                requests.post(f"{cfg['server_base_url']}/api/cmd_res", json={"cmd_id": res["cmd_id"], "output": (p.stdout or "") + (p.stderr or "") or "Выполнено."}, timeout=4)
        except Exception: pass
        FORCE_EVT.wait(35); FORCE_EVT.clear()
if __name__ == "__main__": main()

