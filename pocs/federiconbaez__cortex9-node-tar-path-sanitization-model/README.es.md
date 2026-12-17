# cortex9-node-tar-path-sanitization-model

[English](README.md) · [Guía práctica](PRACTICE.md) · [CI](https://github.com/federiconbaez/cortex9-node-tar-path-sanitization-model/actions/workflows/ci.yml)

Port en Python puro de la sanitización de nombres de entrada de
`Unpack[CHECKPATH]` de node-tar en cuatro tags (**v6.1.0, v6.1.1, v6.1.8,
v6.1.9**) y de las funciones de `path` de Node.js que usa (Node v16.6.0).
Muestra, nombre por nombre, qué decidiría cada versión para
**CVE-2021-32804** (raíces absolutas repetidas) y **CVE-2021-37713** (nombres
relativos a unidad en Windows).

**No se extrae nada.** No se lee ni escribe ningún tar, no se crean
directorios, no se resuelve ni sigue nada en disco y no corre código de
Node.js ni de node-tar. El directorio de extracción es un string. Ver
[LIMITATIONS.md](LIMITATIONS.md).

## Qué se porta

- `nodepath.py`: `normalizeString`, `win32.isAbsolute`, `win32.parse` (solo
  `root`), `win32.resolve`, `posix.isAbsolute`, `posix.resolve` de
  `lib/path.js` de Node v16.6.0.
- `checkpath.py`: `stripAbsolutePath` en sus tres formas (inline de una
  pasada, bucle de 1f036ca, bucle sobre `parsed.root` de 875a37e), los tres
  chequeos de `..`, `normPath`, `winchars.encode`, el chequeo de reemplazo
  del cwd (v6.1.8+) y el de escape (v6.1.9).

`process.cwd()` y `process.env['=C:']` nunca se leen: el escenario los pasa
explícitamente (`process_cwd`, `drive_cwds`).

## Resultados

`REJECT_DOTDOT`, `REJECT_ESCAPED` (chequeo de defensa en profundidad de
v6.1.9), `REJECT_CWD_REPLACE` (v6.1.8+), y si se acepta, `WRITE_INSIDE` /
`WRITE_CWD` / `WRITE_OUTSIDE`. Dónde "aterriza" es un juicio del modelo
(ambos lados canonicalizados con el `resolve` de la plataforma, sin
distinguir mayúsculas en win32), no código de node-tar.

Escenarios a mano: 8 archivos y 19 entradas en `fixtures/expected.json`; la
tabla está en el [README en inglés](README.md#hand-derived-scenarios-fixtures).
Corpus: 396 nombres generados con dos listas propias de `scenario.py`
(no copiados de E ni de suites de test); los resultados se calculan, no se
verifican a mano.

## Diferencia con E (`cortex9-archive-path-escape-validator`)

E es un **validador de política**: lee un nombre con un perfil POSIX o
Windows y rechaza lo absoluto, relativo a unidad, UNC o con `..` que escapa,
sin modificarlo. Este repo es el **port de un extractor concreto**: node-tar
no rechaza nombres absolutos, les **quita** la raíz y sigue, aplica reglas de
raíz win32 incluso en POSIX, y el resultado depende de la versión. La tabla
comparativa del README se generó una vez ejecutando E (commit 27b90fc)
localmente; E no es dependencia ni corre en CI.

## Observación del modelo (contrastada con el código original, no con una extracción)

En el corpus, v6.1.8 en **POSIX** da `WRITE_OUTSIDE` para 4 nombres:
`\../x`, `C:\../x`, `\\?\C:\../x` y `\\srv\share\../x`. En POSIX
`normPath` no hace nada, así que `\..` no es una parte `..` y el chequeo
pasa. Luego `stripAbsolutePath` quita una raíz win32 y queda un `..`
inicial. En v6.1.9 el chequeo de escape rechaza los cuatro.

**Contraste con el código original (cadenas inertes).** En
`tools/oracle/oracle.js` se ejecutan dentro de un `vm` sin `fs` y con todo
`require` bloqueado:
- el texto original del método `[CHECKPATH]` de node-tar;
- `strip-absolute-path.js`, `normalize-windows-path.js` y `winchars.js`;
- `lib/path.js` de Node v16.6.0;
- la línea de `ReadEntry`.

Todo está copiado sin cambios en `tools/oracle/src`, con hashes. En los 1.660
casos (versión, plataforma, nombre) con `ReadEntry`, el original da la misma decisión, raíz
quitada, `entry.path` y `entry.absolute` que el port, también en estos 4
nombres (`review/oracle/`).

Qué **no** demuestra esto:
- No se ejecutó un paquete node-tar instalado ni se extrajo nada.
- No se modelan cabecera, pax ni `Parse`, ni tampoco `mkdir` ni `fs`.
- `WRITE_OUTSIDE` significa que `entry.absolute` queda fuera de cwd tras
  `CHECKPATH`, no que se escriba un archivo.

v6.1.8 ya está dentro del rango afectado de GHSA-5955-9wpr-37jh
(`>= 6.0.0, < 6.1.9`), que dice que CVE-2021-37713 afecta solo a Windows.
Este repo **no** afirma una vulnerabilidad nueva, un CVE nuevo ni una
contradicción con el advisory; queda como ejercicio (nivel 6 de PRACTICE).

## Uso

```sh
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m node_tar_path_model check --platform win32 'C:../x/y/z' 'Y:foo'
python3 scripts/gen_results.py /tmp/out && diff -r results /tmp/out
```

Python ≥ 3.10, solo biblioteca estándar. Licencia: Apache-2.0.
