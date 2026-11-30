# Генератор ключей сопровождения с привязкой к HWID ПК (keygen.py)
import os, hmac, hashlib

SECRET_SALT = b"ChangeMe_Demo_Secret_Salt_2026!" # Должен 1-в-1 совпадать с server.py

def make_key(hwid: str, days: int) -> str:
    hwid = hwid.strip().upper()
    nonce = os.urandom(3).hex().upper()
    payload = f"{hwid}:{days}:{nonce}".encode("utf-8")
    sig = hmac.new(SECRET_SALT, payload, hashlib.sha256).hexdigest()[:6].upper()
    return f"RMM-{days}-{nonce}-{sig}"

if __name__ == "__main__":
    print("=== Генератор лицензионных ключей Branch RMM (HWID) ===")
    hw = input("Введите код ПК клиента (HWID): ").strip().upper()
    if len(hw) >= 4:
        print(f"\nКлюч на 1 месяц (30 дн.):  {make_key(hw, 30)}")
        print(f"Ключ на 1 год  (365 дн.): {make_key(hw, 365)}")
    else:
        print("Ошибка: неверный формат HWID!")
    input("\nНажмите Enter для выхода...")
