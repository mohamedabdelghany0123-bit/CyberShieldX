# CyberShield X - نسخة الترم الأول

منصة بتراقب الأجهزة والشبكة في معمل VMware. قواعد ثابتة بتكتشف **Brute Force** و **Port Scan**،
والنتايج في داش بورد، والمسؤول هو اللي **بيوافق** على الرد (حظر الـ IP). مفيش حاجة بتتحظر من غير موافقة.

دي نسخة مخفّفة لمناقشة الترم الأول. النسخة الكاملة (فيها الـ AI والـ DoS والتقارير) محفوظة
لمناقشة الترم التاني.

## التشغيل

```powershell
cd server
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # في كل نافذة PowerShell جديدة
.\setup.ps1            # مرة واحدة
.\start-server.ps1     # كل مرة، بيسألك على الـ API key
```

لو ظهر خطأ `running scripts is disabled on this system` يبقى نسيت أمر `Set-ExecutionPolicy`
(بيسمح بالسكربتات في النافذة دي بس). أو شغّل السيرفر بأمر واحد:
`powershell -ExecutionPolicy Bypass -File .\start-server.ps1`

افتح `http://192.168.72.1:8000/dashboard`. مفيش موديل ولا dataset مطلوبين.
الـ API key بتختاره إنت (حروف إنجليزي وأرقام و `-` و `_`) ونفسه في الداش بورد وكل أجنت.

## تثبيت الأجنتس

```powershell
scp agents\linux\agent.py agents\linux\install-agent.sh ubuntu@192.168.50.20:~/
ssh -t ubuntu@192.168.50.20 "sudo bash ~/install-agent.sh 192.168.50.20"
```

(لـ N+ استخدم `analyst@192.168.50.40`). Windows: `agents/windows/README.md`.

## الكشف

- Brute Force: 5 محاولات دخول فاشلة في 60 ثانية (High).
- Port Scan: 15 port مختلف في 60 ثانية (Medium).
- سنسورين Suricata (Ubuntu أساسي و N+ احتياطي).

## الداش بورد

Dashboard، Network Traffic (الاتصالات اللي السنسور بيسجلها)، Alert Management
(تفاصيل، حظر وفك حظر بموافقة، حالة التنبيه، تاريخ)، Agents.

الواجهة فاتحة (أبيض) وبسيطة. الاختبارات في `docs/testing.md` والشرح الكامل بالإنجليزي في `README.md`.
