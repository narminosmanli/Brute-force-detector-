# Brute-Force / Şübhəli Giriş Aşkarlayıcısı (SSH Log Analyzer)

SSH `auth.log` formatındakı log fayllarını analiz edərək brute-force giriş cəhdlərini aşkarlayan Python skripti. SOC/SIEM analitiklərinin real iş axınında istifadə etdiyi log-əsaslı təhdid aşkarlama məntiqinin sadələşdirilmiş versiyasıdır.

## Necə işləyir?

1. Log faylındakı `Failed password for ... from <IP> ...` sətirlərini regex ilə tapır
2. Hər IP üçün uğursuz giriş cəhdlərini vaxta görə sıralayır
3. **Sliding window** məntiqi ilə: müəyyən vaxt pəncərəsi (default 60 saniyə) daxilində threshold-dan (default 5) çox cəhd edən IP-ləri "ALERT" kimi qeyd edir
4. Nəticəni konsola çap edir, istəyə görə JSON formatında fayla yazır

## İstifadə

```bash
# Sadə istifadə
python3 brute_force_detector.py sample_auth.log

# Threshold və vaxt pəncərəsini dəyişmək
python3 brute_force_detector.py sample_auth.log --threshold 4 --window 30

# Nəticəni JSON formatında yadda saxlamaq
python3 brute_force_detector.py sample_auth.log --json report.json
```

## Nümunə çıxış

```
3 ŞÜBHƏLİ IP AŞKARLANDI:

  [ALERT] IP: 185.220.101.4
          Cəhd sayı        : 10 (60 saniyə ərzində)
          İlk cəhd         : 2026-08-10T10:05:01
          Son cəhd         : 2026-08-10T10:05:19
          Hədəf istifadəçi : admin, oracle, postgres, root, ubuntu
```

## Fayl strukturu

- `brute_force_detector.py` — əsas skript
- `sample_auth.log` — test üçün nümunə SSH log faylı (3 real brute-force nümunəsi daxil edilib)

## Öyrənilən bacarıqlar

- Regex ilə log parsing
- Sliding-window alqoritmi (vaxt-əsaslı təhlükə aşkarlama)
- `argparse` ilə CLI alət yaratmaq
- JSON formatında struktura salınmış raport

## Növbəti addım

Bu layihə SIEM/SOC istiqamətindəki 3 layihədən birincisidir. Növbəti addımlar:
- Real-time şəbəkə trafiki monitorinqi (scapy ilə)
- Mini-SIEM dashboard (bir neçə log mənbəyini birləşdirən)
