# Voiceover: „CVE-urile kernelului Linux, etichetate pentru triere”, setul de date

Text de citit pentru prezentarea `02-dataset.pdf` (21 de slide-uri). Durată totală: cam 17–19 minute, adică 45–60 de
secunde pe slide. Cuvintele în `font mono` sunt valorile etichetelor: le poți citi așa cum sunt, în engleză.

---

## 1. CVE-urile kernelului Linux, etichetate pentru triere (~30 s)

Bună ziua. În prima prezentare am spus ce date vrem să construim. Astăzi arăt setul de date pe care l-am construit,
cum l-am etichetat și ce am aflat din el.

Pe slide sunt cinci CVE-uri reale din set. Fiecare are trei etichete: ce fel de bug este, cine îl poate declanșa și ce
poate obține atacatorul. De exemplu, primul e o citire în afara limitelor în netfilter, declanșată prin rețea, care
poate scurge informații. Asta vrem să avem pentru fiecare CVE din kernel.

## 2. În prima prezentare am promis patru pași (~45 s)

Am promis patru lucruri și le-am făcut pe toate.

Unu: un LLM a propus cele trei etichete pentru tot setul, peste 24 de mii de CVE-uri, fără niciun eșec.
Doi: am etichetat manual 200 de CVE-uri alese aleator și am măsurat cât de des modelul e de acord cu noi.
Trei: am comparat etichetele noastre cu scorul CVSS, pe CVE-urile despre care se știe că sunt exploatate.
Patru: am construit un agent care răspunde la întrebări despre set.

Le iau pe rând.

## 3. Setul a crescut cu 2.647 de CVE-uri (~40 s)

Setul nu e fix. În octombrie aveam 21.808 CVE-uri care menționează kernelul Linux; pe 6 decembrie aveam 24.455. Doar
în 2026 au apărut peste zece mii, mai mult decât în orice an de până acum. Motivul: din 2024, echipa kernelului emite
singură CVE-uri pentru aproape fiecare fix de securitate.

Concluzia practică: nimeni nu poate citi de mână 25 de CVE-uri noi pe zi. De aici nevoia de etichete automate.

## 4. De la NVD la etichete verificate, cu câteva comenzi (~45 s)

Tot pipeline-ul e în Python și rulează local.

`collect.py` descarcă CVE-urile din NVD și maschează adresele de email din descrieri. `label.py llm` trimite fiecare
descriere unui LLM, împreună cu ghidul nostru de etichetare. `label.py report` compară etichetele modelului cu ale
noastre, câmp cu câmp. `label.py split` împarte setul în train și validation, iar testul e setul nostru verificat
manual. La final, `agent.py` răspunde la întrebări despre setul etichetat.

Acum și datele sunt pe GitHub, deci oricine poate reproduce rezultatele fără să le descarce din nou.

## 5. Oamenii și LLM-ul urmează același ghid (~45 s)

Un lucru important: ghidul de etichetare e trimis modelului cuvânt cu cuvânt, ca prompt. Deci noi și modelul aplicăm
exact aceleași reguli, iar comparația e corectă.

Patru reguli din ghid, ca să vă faceți o idee. Citești doar descrierea, nu CWE-ul și nu scorul CVSS, pentru că sunt
adesea greșite. Dacă textul nu spune cine declanșează bug-ul, alegi `unclear`, nu ghicești. Operațiile care cer root,
ca descărcarea unui modul sau montarea unui disc, înseamnă `local-privileged`. Și un use-after-free e corupere de
memorie, chiar dacă descrierea arată doar un crash.

## 6. 200 de CVE-uri alese aleator sunt etichetele de referință (~45 s)

Ca să știm dacă modelul are dreptate, avem nevoie de etichete de referință: setul „gold”. Sunt 200 de CVE-uri alese
aleator, salvate cu tot textul, ca să rămână aceleași chiar dacă NVD se schimbă.

Etichetele le-am decis noi, echipa, cu Claude Opus 5.5 ca asistent: modelul a propus o etichetă și un motiv, iar noi
le-am verificat față de ghid.

Uitați-vă la grafic: la 91 din 200, deci aproape jumătate, descrierea nu spune cine poate declanșa bug-ul. Asta o să
revină pe parcursul prezentării.

## 7. Tot setul, etichetat de gpt-4.1-mini (~45 s)

Prima rulare pe tot setul a fost cu gpt-4.1-mini. Modelul primește ghidul și o singură descriere. Răspunsul e forțat în
valorile permise, deci nu poate inventa o etichetă. Îi cerem întâi motivul, apoi etichetele, pentru că așa răspunde
mai atent. Rularea e reproductibilă și poate fi oprită și reluată oricând.

Am încercat întâi gpt-4o-mini, dar a fost mai slab pe setul gold, așa că l-am abandonat.

## 8. LLM-ul recunoaște tipul de bug și impactul, dar nu atacatorul (~50 s)

Măsurăm acordul cu Cohen's kappa: 1 înseamnă acord perfect, 0 înseamnă că modelul nu e mai bun decât întâmplarea. Peste
0,6 e considerat acord substanțial.

La tipul de bug, gpt-4.1-mini ajunge la 0,85; la impact, la 0,74. Amândouă sunt bune. Dar la atacator e doar 0,36:
modelul greșește aproape jumătate din cazuri. Câmpul `attacker` e problema principală, iar restul prezentării e în mare
parte despre el.

## 9. La atacator, textul rareori spune răspunsul (~50 s)

Trei exemple.

Primul: un memory leak care trebuie reparat „înainte de descărcarea modulului”. Doar root poate descărca un modul,
deci atacatorul e privilegiat. Modelul nu face legătura și spune `unclear`.

Al doilea: o verificare greșită de lungime într-o funcție WLAN. Modelul presupune că WLAN înseamnă pachete din rețea,
deci `remote`. Dar textul nu spune asta.

Al treilea: un leak când rulezi `cat` pe obiectele kfence. Modelul zice: oricine poate rula `cat`. Dar acele fișiere de
debug sunt doar pentru root.

Deci modelul greșește în ambele direcții: uneori e prea prudent, alteori ghicește.

## 10. Pe tot setul, jumătate din CVE-uri nu spun cine le poate declanșa (~45 s)

Pe tot setul, etichetele arată așa. La tipul de bug domină use-after-free, out-of-bounds și null-pointer. La atacator,
53% sunt `unclear`. La impact, aproape jumătate sunt denial-of-service și un sfert pot corupe memoria kernelului.

Iar aici scorul CVSS nu ajută: dă aproape tuturor 5,5 sau 7,8, deci nu separă un crash banal de o corupere de memorie.

## 11. Etichetele găsesc CVE-urile exploatate mai bine decât CVSS (~60 s)

Testul care contează pentru triere: dintre CVE-urile emise de kernel.org și evaluate de CISA, 31 sunt exploatate,
activ sau cu proof of concept public.

Dacă selectăm după etichetele noastre, adică impact privilege-escalation sau memory-corruption, prindem 21 din 31. Dacă
selectăm după scorul NVD de cel puțin 7, prindem doar 8 din 31. Și pe dos: 23 din cele 106 CVE-uri exploatate din tot
setul au de la NVD un scor de cel mult 5,5. După CVSS ar fi fost ignorate.

Pe CVE-urile vechi rezultatul pare și mai bun, dar acolo descrierea spune adesea direct „gain privileges”. Ca să nu ne
păcălim, comparăm doar pe CVE-urile kernel.org.

## 12. Setul vine împărțit, iar testul e cel verificat de noi (~40 s)

Setul vine împărțit: train și validation, etichetate de LLM, și testul, care e setul gold. Noi evaluăm LLM-uri fără să
le antrenăm, deci folosim doar testul. Train și validation sunt pentru cine vrea să antreneze un model mic.

Împărțim după textul descrierii, nu după ID, ca două CVE-uri cu exact același text să nu ajungă unul în train și unul în
test. Am verificat: nu există suprapuneri.

## 13. Actualizare: DeepSeek recunoaște atacatorul mult mai bine (~60 s)

De aici încolo sunt rezultatele noi, din decembrie.

Am schimbat modelul: deepseek-flash în loc de gpt-4.1-mini, cu același ghid și aceleași 200 de CVE-uri. La tipul de bug
și la impact iese practic la fel. La atacator urcă de la 0,36 la 0,61.

De ce? Aplică regula „doar root poate monta sau încărca un modul”: găsește 22 din 38 de cazuri privilegiate, față de 6
la gpt. Găsește și 10 din 14 cazuri remote, față de 3. Greșelile la atacator scad de la 85 la 53. Și nu vine din prompt:
fără exemplul din prompt, rezultatul e aproape același.

Pentru comparație, am mai pus două etichetări „oarbe”, adică fără să vadă etichetele gold: Claude Sonnet și o persoană,
pe 33 de CVE-uri. Atenție la Sonnet: setul gold a fost propus tot de un model Claude, deci acordul lor nu e o dovadă
independentă.

Tot setul, aproape 25 de mii de CVE-uri, a costat cu DeepSeek cam 2,90 dolari, pentru că 83–85% din prompt vine din
cache.

## 14. Pe tot setul, modelele diferă mai ales la atacator (~45 s)

Pe tot setul, gri e gpt-4.1-mini și negru e DeepSeek. La atacator, DeepSeek spune mai rar `unclear` și de aproape două
ori mai des `local-privileged`: 14% față de 7%. La tipul de bug și la impact, nicio valoare nu se mută cu mai mult de
3,5 puncte.

Pe cele 200 de CVE-uri gold, cele două modele dau aceeași etichetă la 170 pentru tipul de bug, dar doar la 129 pentru
atacator. Extrapolat, cam o treime din tot setul ar avea alt atacator în funcție de model. Deci alegerea modelului
contează exact la câmpul cel mai greu.

## 15. Am verificat și setul gold: o parte din etichete erau greșite (~60 s)

Apoi ne-am întrebat: dacă modelele nu sunt de acord cu gold, poate uneori greșește gold-ul?

Am pus Claude Opus 5.5 să reverifice cele 206 câmpuri unde cineva nu era de acord cu gold, uitându-se și la commit-ul
de fix când descrierea nu ajungea. 46 de etichete încălcau propriul nostru ghid, iar 50 erau greșite față de bug-ul
real.

Apoi a verificat în cod și cele 52 de cazuri `attacker: unclear` pe care nu le contesta nimeni. La 25 dintre ele, codul
arată clar cine poate ajunge la bug.

Rezultatul e o a doua versiune a setului gold, `gold_real`: 75 din 600 de etichete schimbate, iar `unclear` la atacator
scade de la 91 la 47. Setul original rămâne neschimbat, iar fiecare schimbare are dovada ei. Pe parcurs am corectat și
patru reguli din ghid.

## 16. Față de realitate, toate modelele pierd la atacator (~50 s)

Acum comparăm cu ambele versiuni. La tipul de bug și la impact, aproape nimic nu se schimbă. La atacator, toate
modelele scad: DeepSeek de la 0,61 la 0,46, gpt de la 0,36 la 0,25, Sonnet de la 0,69 la 0,49.

Explicația e simplă: cine poate declanșa bug-ul e scris în cod, nu în descriere. Un model care citește doar descrierea
nu are de unde să știe.

Singura care urcă e persoana, de la 0,44 la 0,48, pentru că a folosit ce știe despre kernel, nu doar textul.

## 17. Când DeepSeek poate căuta singur, atacatorul nu mai e „unclear” (~60 s)

Atunci am lăsat modelul să caute. I-am dat trei unelte: diff-ul commit-ului de fix, liniile din codul sursă care îl
interesează și intrarea din NVD. L-am testat pe cele 52 de CVE-uri verificate de Opus.

Doar cu descrierea, DeepSeek spune `unclear` la 51 din 52, deci kappa e aproape zero. Cu căutare, dă un răspuns concret
la 30 și nimerește 14 din cele 25 care au un răspuns real. Kappa urcă de la 0,05 la 0,42, iar impactul se
îmbunătățește și el. A folosit în medie două unelte pe CVE.

Costul crește de vreo nouă ori, dar în cifre absolute rămâne mic: cam 80 de cenți la mia de CVE-uri, față de 9 cenți.

O precizare cinstită: „corect” înseamnă aici „de acord cu Opus”, iar multe dintre verdictele lui au încredere medie.

## 18. Cât costă fiecare mod de a eticheta (~50 s)

Puse cap la cap: doar din descriere, tot setul costă cam 3 dolari. Cu căutare peste tot, cam 19. Cu căutare doar unde
modelul spune `unclear`, adică la vreo 11.500 de CVE-uri, cam 9 dolari. Opus ca subagent costă de zeci de ori mai mult
pe CVE și nu e practic pentru tot setul. O persoană ar avea nevoie de vreo 500 de ore și ar trebui să cunoască
kernelul.

De aici combinația pe care o propunem: tipul de bug și impactul din descriere, atacatorul cu căutare doar unde modelul
spune `unclear`, iar unde modelele nu sunt de acord, verifică un om.

## 19. Un agent răspunde la întrebări despre set (~45 s)

Ultima piesă e agentul. Cele 24 de mii de CVE-uri nu încap într-un prompt, deci modelul nu citește setul. El doar
alege ce unealtă să apeleze și cu ce filtre, de exemplu „caută CVE-urile cu privilege-escalation”, iar codul nostru o
rulează pe fișiere și îi trimite rezultatul. Repetă până are destul ca să răspundă.

În imagine: întrebarea „care subsisteme au cele mai multe bug-uri de escaladare de privilegii”, cu fiecare pas vizibil
live în pagină.

## 20. Ce știm că nu e încă bine (~50 s)

Câteva limite, spuse direct.

La atacator, DeepSeek greșește încă un sfert din cazurile gold și 40% față de realitate. Răspunsul nostru e căutarea în
commit și cod pentru cazurile `unclear`, plus ghidul corectat.

Opus a fost asistent la etichetele gold, deci putem fi influențați de propunerile lui. O persoană a etichetat deja
„orb” 33 de CVE-uri, și vrem încă vreo 30 dintre etichetele schimbate în `gold_real`.

Ghidul a fost ajustat pe același set pe care testăm, deci scorurile sunt probabil puțin optimiste. Setul gold e 85%
kernel.org, deci pe CVE-urile vechi acuratețea nu e măsurată. Și căutarea după „Linux kernel” prinde câteodată alt
software.

## 21. Ce urmează (~40 s)

Patru pași.

Unu: rulăm DeepSeek din nou pe tot setul, cu ghidul corectat; costă cam 3 dolari.
Doi: căutare în commit și cod pentru cele 11.474 de cazuri `attacker: unclear`, cam 9 dolari.
Trei: o persoană verifică „orb” vreo 30 dintre etichetele schimbate în `gold_real`, ca să știm dacă sunt corecte, nu
doar consecvente cu Claude.
Patru: un clasificator mic antrenat pe train și actualizare periodică, pentru că apar peste 25 de CVE-uri noi pe zi.

Codul, datele și etichetele sunt pe GitHub. Vă mulțumesc, aștept întrebări.
