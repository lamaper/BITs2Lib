# Guía práctica / Practice guide

Ejercicios **offline** sobre strings. No se extrae ningún archivo ni se
instala node-tar, y no hace falta ninguna máquina remota. Solo el nivel 6
usa `node`, como oráculo sobre cadenas dentro de un `vm` sin `fs`. *English summary
at the end.*

## Objetivos

1. Leer `[CHECKPATH]` de node-tar y separar sus tres etapas: chequeo de `..`,
   quitar la raíz y resolver contra el cwd.
2. Entender por qué una sola pasada de `parse().root` deja `///etc/passwd`
   absoluto (CVE-2021-32804).
3. Entender los nombres relativos a unidad de Windows (`C:foo`, `C:../foo`) y
   por qué `resolve` sale del cwd sin ningún `..` (CVE-2021-37713).
4. Ver por qué el orden "chequear y después transformar" es frágil, y qué
   aporta un chequeo final sobre la ruta ya resuelta.
5. Comparar un validador de política (E) con el comportamiento de un
   extractor real.

## Prerrequisitos

Python ≥ 3.10. Lectura: los dos diffs (1f036ca, 875a37e), los dos GHSA y
`lib/path.js` de Node v16.6.0 (ver [SOURCES.md](SOURCES.md)).

## Comandos locales

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m node_tar_path_model check --platform posix --version all '////etc/passwd'
PYTHONPATH=src python3 -m node_tar_path_model check --platform win32 'C:../x/y/z' 'Y:foo'
PYTHONPATH=src python3 -m node_tar_path_model scenario fixtures/scenarios/08_drive_cwds_win32.json
python3 scripts/gen_results.py /tmp/out && diff -r results /tmp/out
```

## Ejercicios graduados

**Nivel 1 — a mano.** Para `////etc/passwd` en POSIX, calcula a mano
`win32.parse(p).root` (sigue el bucle UNC de `lib/path.js`). ¿Por qué da `/`
y no `////`? ¿Qué ruta absoluta queda en v6.1.0?

**Nivel 2 — el bucle.** Repite con el bucle de v6.1.1. Para
`c:\c:\c:\c:\\d:\e/f/g` escribe cada iteración (raíz quitada y resto) y
compáralo con el vector del test de 1f036ca.

**Nivel 3 — relativo a unidad.** Con cwd `D:\safety\land`, resuelve a mano
`C:../x/y/z` y `Y:foo` con `win32.resolve`. ¿Qué rama elige `D:\safety\land`
y por qué termina en `C:\`? Repite el escenario 08 con `=C:` = `C:\work`.

**Nivel 4 — el fix.** En v6.1.9, ¿qué chequeo detiene `C:../x/y/z` y cuál
convierte `Y:foo` en `foo`? ¿Por qué `//?/X:/y/z` se quita entero en v6.1.9 y
solo `//` en v6.1.8?

**Nivel 5 — E contra node-tar.** Con la tabla del README, explica para cada
fila por qué E y node-tar difieren. ¿Cuál de los dos te conviene en un
extractor propio y por qué?

**Nivel 6 — observación contrastada solo con el código.** El README lista 4 nombres en POSIX v6.1.8
que el modelo marca `WRITE_OUTSIDE`. Sigue `\../x` etapa por etapa. Escribe
qué tendrías que comprobar en node-tar real para confirmarlo o descartarlo
(por ejemplo, qué hace `ReadEntry` antes). Luego ejecuta
`python scripts/differential.py /tmp/d` y explica por qué los 13 casos `raw`
de win32 v6.1.8 difieren solo en `entry_path`. Comprobación:
`/tmp/d/differential_summary.csv` tiene `mismatch_cases` = 0 en todas las
filas `readentry` y 13 en `6.1.8,win32,raw`. **No lo des por hallazgo** ni lo
pruebes contra sistemas ajenos.

**Nivel 7 — defensa propia.** Escribe para tu propio extractor una función
que (a) normalice separadores según la plataforma, (b) rechace raíces y
nombres relativos a unidad en lugar de quitarlos, (c) compruebe la ruta
resuelta por componentes contra el destino. Pásale el corpus de
`results/corpus.csv` y explica cada diferencia con v6.1.9.

## Vínculo modelo ↔ CVE

| Caso real | En el código |
|---|---|
| Una sola raíz quitada (CVE-2021-32804) | `strip_absolute_path("6.1.0", …)` |
| Fix 1f036ca | `strip_absolute_path("6.1.1"/"6.1.8", …)` |
| `C:../` y `C:foo` en Windows (CVE-2021-37713) | `check_path("6.1.8", Env("win32", …), …)` |
| Fix 875a37e | `strip_absolute_path("6.1.9", …)` y el chequeo `REJECT_ESCAPED` |

## Aplicación defensiva

- Revisar extractores propios: ¿transforman el nombre **después** de
  validarlo? Si lo hacen, la validación debe repetirse sobre el resultado.
- En Windows, tratar `X:` sin separador como no seguro.
- Preferir rechazar a "sanear" en silencio, y registrar el nombre original.

---

## English summary

Offline exercises on strings only: no extraction, no installed node-tar, no
remote machines. Level 6 uses `node` only as a string oracle inside a `vm`
with no `fs`. Levels:

1. Compute `win32.parse('////etc/passwd').root` by hand.
2. Step through the 1f036ca loop.
3. Resolve drive-relative names against `D:\safety\land`, with and without a
   per-drive cwd.
4. Explain each part of the 875a37e fix.
5. Explain every row of the E vs node-tar table.
6. Trace the POSIX v6.1.8 observation (checked only against the original
   code), run `scripts/differential.py` and explain the 13 `raw` mismatches.
   Do not treat it as a finding.
7. Write and test your own reject-not-strip validator against the corpus.
