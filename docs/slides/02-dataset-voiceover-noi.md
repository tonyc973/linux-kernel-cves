# Voiceover de 5 minute: slide-urile noi (13–18)

Cam 510 cuvinte: 5 minute într-un ritm calm, cu pauze la tabele, cam 50 de secunde pe slide.

---

## 13. DeepSeek recunoaște atacatorul mult mai bine (~55 s)

Rezultatele noi, din decembrie. Am schimbat modelul: deepseek-flash în loc de gpt-4.1-mini, cu același ghid și pe
aceleași 200 de CVE-uri gold. La tipul de bug și la impact iese practic la fel, dar la atacator kappa urcă de la 0,36
la 0,61.

Diferența vine dintr-o regulă din ghid: operațiile care cer root, ca montarea sau încărcarea unui modul, înseamnă
atacator privilegiat. DeepSeek o aplică: găsește 22 din 38 de astfel de cazuri, gpt doar 6. Și nu e meritul promptului:
fără exemplul din prompt, rezultatul e aproape același.

Tot setul, aproape 25 de mii de CVE-uri, a costat cam 3 dolari.

## 14. Pe tot setul, modelele diferă mai ales la atacator (~45 s)

Pe tot setul, gri e gpt și negru e DeepSeek. La tipul de bug și la impact, distribuțiile aproape se suprapun. La
atacator, DeepSeek spune mai rar `unclear` și de două ori mai des `local-privileged`.

Pe cele 200 de CVE-uri gold, modelele dau aceeași etichetă de atacator doar la 129. Extrapolat, cam o treime din set ar
avea alt atacator, în funcție de model. Deci alegerea modelului contează exact la câmpul cel mai greu.

## 15. Am verificat și setul gold (~55 s)

Dacă modelele nu sunt de acord cu gold, poate uneori greșește gold-ul. Am pus Claude Opus 5.5 să reverifice cele 206
câmpuri disputate, uitându-se și la commit-ul de fix. A găsit 50 de etichete greșite față de bug-ul real.

Apoi a verificat în cod și 52 de cazuri `unclear` pe care nu le contesta nimeni: la 25 dintre ele, codul arată clar cine
poate ajunge la bug.

Rezultatul e o a doua versiune a setului gold, `gold_real`: 75 din 600 de etichete schimbate. `Unclear` la atacator
scade de la 91 la 47. Setul original rămâne neschimbat, iar fiecare schimbare are dovada ei.

## 16. Față de realitate, toate modelele pierd la atacator (~45 s)

Comparate cu realitatea, la tipul de bug și la impact scorurile aproape nu se mișcă. La atacator scad toate: DeepSeek
de la 0,61 la 0,46, gpt la 0,25, Sonnet la 0,49.

Explicația: cine poate declanșa un bug e scris în cod, nu în descriere. Singura care urcă e persoana care a etichetat
„orb”, pentru că a folosit ce știe despre kernel, nu doar textul.

## 17. Când DeepSeek poate căuta singur (~55 s)

Așa că am lăsat modelul să caute. I-am dat trei unelte: diff-ul commit-ului de fix, codul sursă și intrarea din NVD.
L-am testat pe cele 52 de CVE-uri verificate de Opus.

Doar cu descrierea, DeepSeek spune `unclear` la 51 din 52. Cu căutare, dă un răspuns concret la 30 și nimerește 14 din
cele 25 care au un răspuns real. Kappa urcă de la aproape zero la 0,42. Costul crește de nouă ori, dar rămâne sub un
dolar la mia de CVE-uri.

O precizare: aici „corect” înseamnă „de acord cu Opus”, iar multe dintre verdictele lui au încredere medie.

## 18. Cât costă și cum combinăm (~45 s)

Pe tot setul: doar din descriere, cam 3 dolari. Cu căutare peste tot, cam 19. Opus ar costa de zeci de ori mai mult, iar
o persoană ar avea nevoie de vreo 500 de ore.

Propunem deci o combinație: tipul de bug și impactul din descriere. Atacatorul cu căutare doar unde modelul spune
`unclear`, cam 11.500 de CVE-uri și vreo 9 dolari. Iar unde modelele nu sunt de acord, verifică un om.
