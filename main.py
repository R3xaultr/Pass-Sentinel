import hashlib
import math
import re
import secrets
import string
import requests

BANNER = r"""
  ____   _    ____ ____    ____  _____ _   _ _____ ___ _   _ _____ _     

 |  _ \ / \  / ___/ ___|  / ___|| ____| \ | |_   _|_ _| \ | | ____| |    
 | |_) / _ \ \___ \___ \  \___ \|  _| |  \| | | |  | ||  \| |  _| | |    
 |  __/ ___ \ ___) |__) |  ___) | |___| |\  | | |  | || |\  | |___| |___ 
 |_| /_/   \_\____/____/  |____/|_____|_| \_| |_| |___|_| \_|_____|_____|
 
                    Password & Breach Audit | by R3xaul
===========================================================================
"""

def entropi_hesapla(sifre):
    havuz = 0
    if re.search(r"[a-z]", sifre): havuz += 26
    if re.search(r"[A-Z]", sifre): havuz += 26
    if re.search(r"[0-9]", sifre): havuz += 10
    if re.search(r"[^a-zA-Z0-9]", sifre): havuz += 32
    if havuz == 0:
        return 0
    return round(len(sifre) * math.log2(havuz), 2)

def zayif_kalip_kontrol(sifre):
    uyarilar = []
    if len(sifre) < 12:
        uyarilar.append("En az 12 karakter olmalı.")
    if not re.search(r"[A-Z]", sifre):
        uyarilar.append("Büyük harf eksik.")
    if not re.search(r"[a-z]", sifre):
        uyarilar.append("Küçük harf eksik.")
    if not re.search(r"[0-9]", sifre):
        uyarilar.append("Rakam eksik.")
    if not re.search(r"[^a-zA-Z0-9]", sifre):
        uyarilar.append("Özel karakter (!@#$ vb.) eksik.")
    if re.search(r"(.)\1{2,}", sifre):
        uyarilar.append("Art arda tekrar eden karakterler var (örn: aaa, 111).")
    return uyarilar

def sizinti_kontrol(sifre):
    sha1 = hashlib.sha1(sifre.encode("utf-8")).hexdigest().upper()
    ilk_bes, kalan = sha1[:5], sha1[5:]
    url = f"https://pwnedpasswords.com{ilk_bes}"
    
    try:
        cevap = requests.get(url, timeout=5)
        cevap.raise_for_status()
    except requests.RequestException as hata:
        return -1, str(hata)

    for satir in cevap.text.splitlines():
        hash_ek, sayi = satir.split(":")
        if hash_ek == kalan:
            return int(sayi), None
    return 0, None

def guclu_sifre_uret(uzunluk=16):
    karakterler = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return "".join(secrets.choice(karakterler) for _ in range(uzunluk))

def main():
    print(BANNER)
    sifre = input("Analiz edilecek şifreyi girin: ")
    
    if not sifre:
        print("Boş şifre girilemez.")
        return

    entropi = entropi_hesapla(sifre)
    uyarilar = zayif_kalip_kontrol(sifre)
    sizinti_sayisi, hata = sizinti_kontrol(sifre)

    print(f"\n[*] Şifre Entropisi: {entropi} bit")
    if entropi < 40:
        print("    Durum: Çok Zayıf (Saniyeler içinde kırılabilir)")
    elif entropi < 60:
        print("    Durum: Orta (Modern donanımlarla kırılabilir)")
    else:
        print("    Durum: Güçlü (Kaba kuvvet saldırılarına dayanıklı)")

    if uyarilar:
        print("\n[!] Tespit Edilen Zayıflıklar:")
        for u in uyarilar:
            print(f"    - {u}")

    print("\n[*] Veri İhlali (Have I Been Pwned) Sonucu:")
    if hata:
        print(f"    Bağlantı hatası: {hata}")
    elif sizinti_sayisi > 0:
        print(f"    [TEHLİKE] Bu şifre veri sızıntılarında {sizinti_sayisi:,} kez bulunmuş!")
    else:
        print("    [TEMİZ] Bilinen veri sızıntılarında rastlanmadı.")

    if uyarilar or sizinti_sayisi > 0:
        print(f"\n[+] Önerilen Güvenli Şifre: {guclu_sifre_uret()}")

if __name__ == "__main__":
    main()
