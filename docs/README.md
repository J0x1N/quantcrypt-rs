# QuantCrypt-RS · Documentación

Estudio y migración a Rust de [QuantCrypt](https://github.com/aabmets/quantcrypt) 1.0.1 (Python), de Mattias Aabmets.

## Estado a 16 de diciembre de 2026

1. **Fases 0 y 1 implementadas.** Workspace de Rust, corpus de compatibilidad congelado, CI definida y un lector de archivos `.kptn` y claves `.qc` en `crates/quantcrypt-legacy`.
2. **Compatibilidad verificada**: los 34 archivos del corpus y más de 2.000 archivos generados al azar con el original se descifran idénticos byte a byte.
3. **Rendimiento medido**: 1 GiB se descifra en 2,7 s frente a 12,3 s en Python (4,5×), con 18 MiB de RAM frente a 129 MiB.
4. **Siguiente**: fase 2, cifrado nuevo en formato `age` con claves poscuánticas híbridas.

## Documentos

| Documento | Contenido |
|---|---|
| [01 · Análisis](01-analisis.md) | Arquitectura, funcionalidades, algoritmos, dependencias y licencias del original |
| [02 · Instalación](02-instalacion.md) | Cómo levantar el original en un entorno aislado y qué se verificó |
| [03 · Benchmarks](03-benchmarks.md) | Mediciones del original y del lector en Rust |
| [05 · Bibliotecas Rust](05-bibliotecas-rust.md) | Sustitutos elegidos, alternativas y trampas |
| [06 · Compatibilidad](06-compatibilidad.md) | Qué se conserva, especificación del formato `.kptn` y cómo descifrar archivos antiguos |
| [07 · Plan de migración](07-plan-de-migracion.md) | Decisiones, arquitectura, roadmap y estado de cada fase |

Los benchmarks reproducibles están en [`../benchmarks/`](../benchmarks/).
