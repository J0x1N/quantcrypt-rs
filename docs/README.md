# QuantCrypt-RS · Documentación

Estudio y migración a Rust de [QuantCrypt](https://github.com/aabmets/quantcrypt) 1.0.1 (Python), de Mattias Aabmets.

## Estado a 20 de diciembre de 2026

1. **Fases 0 a 4 implementadas.** Cifrado poscuántico en formato `age`, firmas ML-DSA, lectura y migración de archivos `.kptn`, y la herramienta de terminal `quantcrypt`.
2. **Compatibilidad verificada**: con QuantCrypt 1.x (los 34 archivos del corpus y más de 2.000 generados al azar) y con age de Go en ambos sentidos (88 archivos).
3. **Rendimiento medido**: 1 GiB se cifra en 0,57 s y se descifra en 0,49 s, frente a unos 12 s en Python, con 15 MiB de RAM.
4. **Primera beta pública** (`0.1.0-beta.1`), con binarios para Linux, macOS y Windows con licencias, SBOM, sumas y atestación de procedencia. Ver [CHANGELOG](../CHANGELOG.md) y [SECURITY](../SECURITY.md).
5. **Siguiente**: revisión criptográfica externa y versión 1.0. La aplicación gráfica va después.

## Documentos

| Documento | Contenido |
|---|---|
| [01 · Análisis](01-analisis.md) | Arquitectura, funcionalidades, algoritmos, dependencias y licencias del original |
| [02 · Instalación](02-instalacion.md) | Cómo levantar el original en un entorno aislado y qué se verificó |
| [03 · Benchmarks](03-benchmarks.md) | Mediciones del original y de Rust, y qué parte de la mejora se debe a qué |
| [05 · Bibliotecas Rust](05-bibliotecas-rust.md) | Sustitutos elegidos, alternativas y trampas |
| [06 · Compatibilidad](06-compatibilidad.md) | Qué se conserva, especificación del formato `.kptn` y cómo descifrar archivos antiguos |
| [07 · Plan de migración](07-plan-de-migracion.md) | Decisiones, arquitectura, roadmap y estado de cada fase |
| [08 · Guía de uso](08-uso.md) | Cifrar, descifrar, firmar y migrar; formatos de archivo y límites conocidos |

Los benchmarks reproducibles están en [`../benchmarks/`](../benchmarks/).
