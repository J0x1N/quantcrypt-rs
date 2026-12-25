use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

fn parse_threads(text: &str) -> Result<NonZeroUsize, String> {
    let n: usize = text
        .parse()
        .map_err(|_| "tiene que ser un número entero".to_owned())?;
    match NonZeroUsize::new(n) {
        Some(n) if n <= quantcrypt::MAX_THREADS => Ok(n),
        _ => Err(format!(
            "tiene que estar entre 1 y {}",
            quantcrypt::MAX_THREADS
        )),
    }
}

#[derive(Parser)]
#[command(
    name = "quantcrypt",
    version,
    about = "Cifrado poscuántico de archivos: age con ML-KEM-768 + X25519, y firmas ML-DSA",
    after_help = "Códigos de salida:\n  \
        0    todo bien\n  \
        1    error (archivos, permisos, disco...)\n  \
        2    argumentos incorrectos\n  \
        3    no se pudo descifrar: clave equivocada o archivo dañado\n  \
        4    la firma no es válida\n  \
        5    el archivo de salida ya existe\n  \
        6    passphrase incorrecta o no disponible\n  \
        130  cancelado (Ctrl-C, SIGTERM o SIGHUP)"
)]
pub struct Cli {
    /// Escribe el resultado, o el error, como JSON en la salida estándar
    #[arg(long, global = true)]
    pub json: bool,

    /// No muestra progreso ni avisos
    #[arg(long, short, global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Genera un par de claves, para cifrar o para firmar
    Keygen(Keygen),
    /// Consulta o modifica una clave secreta existente
    #[command(subcommand)]
    Key(KeyCommand),
    /// Cifra un archivo para uno o varios destinatarios
    Encrypt(Encrypt),
    /// Descifra un archivo
    Decrypt(Decrypt),
    /// Firma un archivo
    Sign(Sign),
    /// Comprueba la firma de un archivo
    Verify(Verify),
    /// Convierte un archivo .kptn de QuantCrypt 1.x al formato nuevo
    Migrate(Migrate),
    /// Dice qué es un archivo, sin descifrarlo ni pedir ninguna clave
    Inspect(Inspect),
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Level {
    #[value(name = "ml-dsa-44")]
    MlDsa44,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

#[derive(Args)]
pub struct Keygen {
    /// Dónde guardar la clave secreta. La pública se guarda al lado, con `.pub`
    #[arg(short, long, value_name = "RUTA")]
    pub output: PathBuf,

    /// Genera una clave de firma en lugar de una de cifrado
    #[arg(
        long,
        value_name = "NIVEL",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "ml-dsa-65"
    )]
    pub sign: Option<Level>,

    /// Lee la passphrase de la primera línea de este archivo, en lugar de preguntarla
    #[arg(long, value_name = "ARCHIVO", conflicts_with = "no_passphrase")]
    pub passphrase_file: Option<PathBuf>,

    /// Guarda la clave secreta sin cifrar
    #[arg(long)]
    pub no_passphrase: bool,
}

#[derive(Subcommand)]
pub enum KeyCommand {
    /// Muestra el tipo, el identificador y la clave pública
    Show {
        /// Archivo de clave secreta
        key: PathBuf,
        /// Lee la passphrase de la primera línea de este archivo
        #[arg(long, value_name = "ARCHIVO")]
        passphrase_file: Option<PathBuf>,
    },
    /// Cambia, pone o quita la passphrase
    Passwd {
        /// Archivo de clave secreta. Se reemplaza de forma atómica
        key: PathBuf,
        /// Lee la passphrase actual de la primera línea de este archivo
        #[arg(long, value_name = "ARCHIVO")]
        passphrase_file: Option<PathBuf>,
        /// Lee la passphrase nueva de la primera línea de este archivo
        #[arg(long, value_name = "ARCHIVO", conflicts_with = "no_passphrase")]
        new_passphrase_file: Option<PathBuf>,
        /// Deja la clave sin cifrar
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Exporta una clave de cifrado en el formato de `age`, SIN cifrar
    Export {
        /// Archivo de clave secreta
        key: PathBuf,
        /// Archivo de destino. No debe existir
        #[arg(short, long, value_name = "RUTA")]
        output: PathBuf,
        /// Lee la passphrase de la primera línea de este archivo
        #[arg(long, value_name = "ARCHIVO")]
        passphrase_file: Option<PathBuf>,
    },
}

#[derive(Args)]
pub struct Recipients {
    /// Destinatario `age1pq1...`. Se puede repetir
    #[arg(short, long = "recipient", value_name = "CLAVE")]
    pub recipients: Vec<String>,

    /// Archivo con destinatarios, uno por línea (por ejemplo, un `.pub`). Se puede repetir
    #[arg(short = 'R', long = "recipients-file", value_name = "ARCHIVO")]
    pub recipients_files: Vec<PathBuf>,
}

#[derive(Args)]
pub struct Encrypt {
    /// Archivo a cifrar. Sin él, o con `-`, se lee de la entrada estándar
    pub input: Option<PathBuf>,

    #[command(flatten)]
    pub to: Recipients,

    /// Archivo de salida, o `-` para la salida estándar [por defecto: <entrada>.age]
    #[arg(short, long, value_name = "RUTA")]
    pub output: Option<PathBuf>,

    /// Reemplaza el archivo de salida si ya existe
    #[arg(short, long)]
    pub force: bool,

    /// Número de hilos, de 1 a 32 [por defecto: núcleos disponibles, hasta 4]. Cada hilo
    /// añade en torno a 1,5 MiB de memoria
    #[arg(long, value_name = "N", value_parser = parse_threads)]
    pub threads: Option<NonZeroUsize>,
}

#[derive(Args)]
pub struct Decrypt {
    /// Archivo a descifrar. Sin él, o con `-`, se lee de la entrada estándar
    pub input: Option<PathBuf>,

    /// Clave secreta: de QuantCrypt-RS o un archivo de identidades de age. Se puede repetir
    #[arg(short, long = "identity", value_name = "ARCHIVO", required = true)]
    pub identities: Vec<PathBuf>,

    /// Lee la passphrase de la primera línea de este archivo
    #[arg(long, value_name = "ARCHIVO")]
    pub passphrase_file: Option<PathBuf>,

    /// Archivo de salida, o `-` para la salida estándar [por defecto: <entrada> sin .age]
    #[arg(short, long, value_name = "RUTA", conflicts_with = "check")]
    pub output: Option<PathBuf>,

    /// Reemplaza el archivo de salida si ya existe
    #[arg(short, long, conflicts_with = "check")]
    pub force: bool,

    /// Solo comprueba que el archivo se puede descifrar y que está íntegro. No escribe nada
    #[arg(long)]
    pub check: bool,

    /// Número de hilos, de 1 a 32 [por defecto: núcleos disponibles, hasta 4]. Cada hilo
    /// añade en torno a 1,5 MiB de memoria
    #[arg(long, value_name = "N", value_parser = parse_threads)]
    pub threads: Option<NonZeroUsize>,
}

#[derive(Args)]
pub struct Sign {
    /// Archivo a firmar. Sin él, o con `-`, se lee de la entrada estándar
    pub input: Option<PathBuf>,

    /// Clave secreta de firma
    #[arg(short, long, value_name = "ARCHIVO")]
    pub key: PathBuf,

    /// Lee la passphrase de la primera línea de este archivo
    #[arg(long, value_name = "ARCHIVO")]
    pub passphrase_file: Option<PathBuf>,

    /// Archivo de firma, o `-` para la salida estándar [por defecto: <entrada>.qsig]
    #[arg(short, long, value_name = "RUTA")]
    pub output: Option<PathBuf>,

    /// Reemplaza el archivo de firma si ya existe
    #[arg(short, long)]
    pub force: bool,
}

#[derive(Args)]
pub struct Verify {
    /// Archivo firmado. Sin él, o con `-`, se lee de la entrada estándar
    pub input: Option<PathBuf>,

    /// Clave pública de quien firma
    #[arg(short, long, value_name = "ARCHIVO")]
    pub public_key: PathBuf,

    /// Archivo de firma [por defecto: <entrada>.qsig]
    #[arg(short, long, value_name = "ARCHIVO")]
    pub signature: Option<PathBuf>,

    /// La firma y la clave pública (.qc) son de QuantCrypt 1.x
    #[arg(long)]
    pub legacy: bool,
}

#[derive(Args)]
pub struct Migrate {
    /// Archivo .kptn. No se modifica ni se borra
    pub input: PathBuf,

    #[command(flatten)]
    pub to: Recipients,

    /// Clave secreta ML-KEM (.qc) con la que se descifra el archivo antiguo
    #[arg(
        long,
        value_name = "ARCHIVO",
        required_unless_present = "old_symmetric_key",
        conflicts_with = "old_symmetric_key"
    )]
    pub old_key: Option<PathBuf>,

    /// Clave simétrica de 64 bytes, si el archivo se hizo con KryptonFile
    #[arg(long, value_name = "ARCHIVO")]
    pub old_symmetric_key: Option<PathBuf>,

    /// `context` con el que se cifró, en hexadecimal, si no era el de por defecto
    #[arg(long, value_name = "HEX")]
    pub context: Option<String>,

    /// Tamaño de bloque en bytes con el que se cifró, si no era el automático. Si se
    /// reutilizó una instancia de KryptonFile, es el del primer archivo que cifró
    #[arg(long, value_name = "BYTES")]
    pub chunk_size: Option<u32>,

    /// Parámetros de Argon2 con los que se cifró, si no eran los de por defecto
    #[arg(
        long,
        value_name = "KIB,PASADAS,CARRILES,SALT",
        conflicts_with = "old_symmetric_key"
    )]
    pub kdf: Option<String>,

    /// Archivo de salida [por defecto: <entrada> con extensión .age]
    #[arg(short, long, value_name = "RUTA")]
    pub output: Option<PathBuf>,

    /// Reemplaza el archivo de salida si ya existe
    #[arg(short, long)]
    pub force: bool,

    /// Número de hilos, de 1 a 32 [por defecto: núcleos disponibles, hasta 4]. Cada hilo
    /// añade en torno a 1,5 MiB de memoria
    #[arg(long, value_name = "N", value_parser = parse_threads)]
    pub threads: Option<NonZeroUsize>,
}

#[derive(Args)]
pub struct Inspect {
    /// Archivo a identificar
    pub file: PathBuf,
}
