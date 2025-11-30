<?php
/**
 * index.php - VIBRA (Login + Dashboard + CRUD completo) - Versión Unificada y Mejorada
 * Este archivo contiene toda la lógica (Config, DB, Auth, CRUD) y la presentación (Login, Dashboard)
 * en un solo lugar. Utiliza PDO para consultas seguras, un sistema de mensajes flash
 * y un diseño responsive con fondo de Imagen en el Login.
 */
session_start();

// -----------------------------------------------------------------------------
// I. CONFIGURACIÓN Y CONSTANTES
// -----------------------------------------------------------------------------
const DB_HOST = "localhost";
const DB_USER = "root";
const DB_PASS = "";
const DB_NAME = "vibra";

const VALID_TABLES = ['usuarios', 'musicos', 'mensajes', 'contrataciones', 'reportes'];
const PASS_COLUMN = 'pass';
const EMAIL_COLUMN = 'correo';

// >>> CAMBIO CLAVE: Ahora es una imagen fija para asegurar el funcionamiento <<<
const LOGIN_BACKGROUND_IMAGE = "https://cdn.pixabay.com/photo/2015/09/02/12/35/rock-and-roll-918903_1280.jpg"; 

const VIDEO_DASHBOARD_CDN = "https://cdn.pixabay.com/video/2025/04/09/270983_tiny.mp4"; // Este sigue siendo video

// -----------------------------------------------------------------------------
// II. UTILIDADES Y SEGURIDAD
// -----------------------------------------------------------------------------

function h(string $s): string {
    return htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function esc_table(string $t): string {
    return preg_replace('/[^a-z0-9_]/i', '', $t);
}

function get_csrf_token(): string {
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(24));
    }
    return $_SESSION['csrf_token'];
}

function validate_csrf(): bool {
    return isset($_POST['csrf_token']) && hash_equals($_POST['csrf_token'], get_csrf_token());
}

function redirect_exit(string $location) {
    header("Location: $location");
    exit;
}

function set_flash_message(string $type, string $message) {
    $_SESSION['flash'] = ['type' => $type, 'message' => $message];
}

function get_flash_message(): ?array {
    $flash = $_SESSION['flash'] ?? null;
    unset($_SESSION['flash']);
    return $flash;
}

// -----------------------------------------------------------------------------
// III. CLASE DATABASE (PDO)
// -----------------------------------------------------------------------------

class Database {
    private $pdo;

    public function __construct() {
        $dsn = 'mysql:host=' . DB_HOST . ';dbname=' . DB_NAME . ';charset=utf8mb4';
        $options = [
            PDO::ATTR_ERRMODE              => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES     => false,
        ];
        try {
            $this->pdo = new PDO($dsn, DB_USER, DB_PASS, $options);
        } catch (\PDOException $e) {
            error_log("Database connection failed: " . $e->getMessage());
            die("Error de conexión a la base de datos.");
        }
    }

    public function select(string $sql, array $params = []): array {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->fetchAll();
    }

    public function execute(string $sql, array $params = []): int {
        $stmt = $this->pdo->prepare($sql);
        $stmt->execute($params);
        return $stmt->rowCount();
    }

    public function getColumns(string $table): array {
        $safeTable = esc_table($table);
        $sql = "SHOW COLUMNS FROM `$safeTable`";
        return array_column($this->select($sql), 'Field');
    }

    public function getPrimaryKey(string $table): string {
        $safeTable = esc_table($table);
        $sql = "SHOW KEYS FROM `$safeTable` WHERE Key_name = 'PRIMARY'";
        $result = $this->select($sql);
        return $result[0]['Column_name'] ?? 'id';
    }
}

// Inicializar base de datos
$db = new Database();
$CSRF_TOKEN = get_csrf_token();
$flash = get_flash_message();

// -----------------------------------------------------------------------------
// IV. AUTENTICACIÓN
// -----------------------------------------------------------------------------

function handle_logout() {
    if (isset($_GET['logout'])) {
        session_unset();
        session_destroy();
        redirect_exit("index.php");
    }
}

function handle_login_request(Database $db) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_POST['login_action'])) {
        return;
    }

    $email = filter_input(INPUT_POST, 'correo', FILTER_SANITIZE_EMAIL);
    $pass_input = filter_input(INPUT_POST, 'pass', FILTER_UNSAFE_RAW);

    if (empty($email) || empty($pass_input)) {
        set_flash_message('error', "Por favor ingresa correo y contraseña.");
        return;
    }

    try {
        $sql = "SELECT * FROM `usuarios` WHERE `" . EMAIL_COLUMN . "` = ? LIMIT 1";
        $user = $db->select($sql, [$email])[0] ?? null;

        if (!$user) {
            set_flash_message('error', "Correo o contraseña incorrectos.");
            return;
        }

        $stored_pass = $user[PASS_COLUMN] ?? '';
        $ok = false;

        if (password_verify($pass_input, $stored_pass)) {
            $ok = true;
        } else if (hash_equals((string)$stored_pass, (string)$pass_input) && strlen($stored_pass) <= 60) {
            $ok = true; // Solo si necesitas soporte legacy
        }

        if ($ok) {
            session_regenerate_id(true);
            $_SESSION['user_email'] = $user[EMAIL_COLUMN];
            $_SESSION['user_name'] = $user['nombre'] ?? $user[EMAIL_COLUMN];
            redirect_exit('index.php');
        } else {
            set_flash_message('error', "Correo o contraseña incorrectos.");
        }
    } catch (\Exception $e) {
        error_log("Login error: " . $e->getMessage());
        set_flash_message('error', "Error al intentar iniciar sesión. Intenta de nuevo más tarde.");
    }
}

handle_logout();
handle_login_request($db);

// -----------------------------------------------------------------------------
// V. VISTA DE LOGIN (Si no está autenticado)
// -----------------------------------------------------------------------------
if (!isset($_SESSION['user_email'])) {
    $login_error = $flash && $flash['type'] === 'error' ? $flash['message'] : null;
    
    // Usamos la constante de imagen
    $background_src = LOGIN_BACKGROUND_IMAGE; 
    
    ?>
    <!doctype html>
    <html lang="es">
    <head>
      <meta charset="utf-8">
      <meta name="viewport" content="width=device-width,initial-scale=1">
      <title>VIBRA • Login</title>
      <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.1/dist/css/bootstrap.min.css" rel="stylesheet">
      <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css">
      <style>
        :root{ --accent:#7c3aed; --accent2:#06b6d4; }
        body,html{height:100%;margin:0;font-family:Inter, Poppins, sans-serif;background:#071021;}
        
        /* >>> CAMBIO CLAVE DE ESTILO: Usa imagen en lugar de video <<< */
        .bg-video { 
            position:fixed; 
            inset:0; 
            z-index:-2; 
            overflow:hidden; 
            background-image: url('<?php echo h($background_src); ?>');
            background-size: cover;
            background-position: center;
            filter:brightness(.35) saturate(1.05); /* Aplica el filtro a la imagen */
            transform:scale(1.02); 
        }
        
        .overlay { position:fixed; inset:0; background: linear-gradient(135deg, rgba(7,10,21,0.45), rgba(4,8,16,0.35)); z-index:-1; }
        .center-card { min-height:100vh; display:flex; align-items:center; justify-content:center; padding:20px; }
        .card-login { 
            width:100%; max-width:520px; border-radius:16px; padding:28px; 
            background:rgba(255,255,255,0.03); backdrop-filter: blur(6px); color:white; 
            border:1px solid rgba(255,255,255,0.04); box-shadow:0 20px 80px rgba(2,6,23,0.6); 
            transform:translateY(20px); opacity:0; animation:floatIn .6s forwards; 
        }
        @keyframes floatIn { to{ transform:none; opacity:1; } }
        h1{ color:#fff; font-weight:700; letter-spacing:1px; }
        .form-control { background: rgba(255,255,255,0.04); border:none; color:#fff; transition: box-shadow .18s, transform .18s; }
        .form-control::placeholder { color: rgba(255,255,255,0.6); }
        .form-control:focus{ box-shadow:0 8px 40px rgba(124,58,237,0.12); transform:translateY(-3px); }
        .btn-login { background: linear-gradient(90deg,var(--accent),var(--accent2)); color:#021024; border:none; box-shadow:0 12px 40px rgba(6,182,212,0.12); transition: transform .15s; font-weight:700; }
        .btn-login:hover{ transform:translateY(-3px) scale(1.02); }
        .muted { color: rgba(255,255,255,0.85); font-size:0.95rem; }
        .logo { width:70px; height:70px; border-radius:12px; display:inline-flex; align-items:center; justify-content:center; background:linear-gradient(135deg,#ffffff11, #ffffff05); box-shadow: 0 8px 30px rgba(0,0,0,0.4); }
        footer { text-align:center; color:rgba(255,255,255,0.7); margin-top:12px; font-size:0.9rem; }
      </style>
    </head>
    <body style="margin:0; padding:0; overflow:hidden;">
    <div class="bg-video" id="image-background" aria-hidden="true">
        </div>
    <div class="overlay"></div>

    <div class="center-card">
      <div class="card-login">
        <div class="d-flex align-items-center mb-3">
          <div class="logo me-3"><i class="bi bi-music-note-list" style="font-size:28px;color:white;"></i></div>
          <div>
            <h1>VIBRA</h1>
            <div class="muted">Panel administrativo • Inicia sesión</div>
          </div>
        </div>

        <?php if ($login_error): ?>
          <div class="alert alert-danger"><?php echo h($login_error); ?></div>
        <?php endif; ?>

        <form method="POST" class="mt-3" autocomplete="off">
          <input type="hidden" name="login_action" value="login">
          <div class="row g-2">
            <div class="col-12">
              <label class="form-label muted">Correo</label>
              <input type="email" name="correo" class="form-control" required placeholder="tu@correo.com" value="<?php echo isset($_POST['correo'])?h($_POST['correo']):''; ?>">
            </div>
            <div class="col-12">
              <label class="form-label muted">Contraseña</label>
              <input type="password" name="pass" class="form-control" required placeholder="Contraseña">
            </div>
          </div>

          <div class="d-grid mt-3">
            <button class="btn btn-login btn-lg">Ingresar</button>
          </div>
          <div class="text-center mt-3 muted">¿No tienes cuenta? Agrega un usuario en la base de datos.</div>
        </form>

        <footer class="mt-4">© <?php echo date('Y'); ?> VIBRA — Administración</footer>
      </div>
    </div>
    
    </body>
    </html>
    <?php
    exit;
}

// -----------------------------------------------------------------------------
// VI. MANEJO DE CRUD (Para usuario autenticado)
// -----------------------------------------------------------------------------
function handle_crud_request(Database $db) {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_POST['action'])) {
        return;
    }

    $target_table = esc_table(filter_input(INPUT_POST, 'table', FILTER_SANITIZE_STRING));

    if (!validate_csrf()) {
        set_flash_message('error', "Token de seguridad inválido. Recarga la página.");
    } elseif (!in_array($target_table, VALID_TABLES)) {
        set_flash_message('error', "Tabla no permitida: " . h($target_table));
    } else {
        try {
            $action = filter_input(INPUT_POST, 'action', FILTER_SANITIZE_STRING);
            $columns_target = $db->getColumns($target_table);
            $pk_target = $db->getPrimaryKey($target_table);
            $pk_value = filter_input(INPUT_POST, 'id', FILTER_UNSAFE_RAW);
            $data = [];

            // 1. Delete
            if ($action === 'delete' && $pk_value !== null) {
                $sql = "DELETE FROM `$target_table` WHERE `$pk_target` = ?";
                $db->execute($sql, [$pk_value]);
                set_flash_message('notice', "Registro eliminado de $target_table.");
            } else {
                // 2. Build data for Insert/Update
                foreach ($columns_target as $col) {
                    $val = filter_input(INPUT_POST, $col, FILTER_UNSAFE_RAW, FILTER_NULL_ON_FAILURE);
                    if ($action !== 'add' && $col === $pk_target) continue;
                    
                    if ($col === PASS_COLUMN) {
                        if ($val !== null && $val !== '') {
                            $data[$col] = password_hash($val, PASSWORD_DEFAULT);
                        } else if ($action === 'edit') {
                            continue; // Ignorar si vacío en edición
                        }
                    } else {
                        $data[$col] = ($val === '') ? null : $val;
                    }
                }

                // 3. Add
                if ($action === 'add') {
                    if (!empty($data)) {
                        $cols_list = array_keys($data);
                        $placeholders = implode(',', array_fill(0, count($cols_list), '?'));
                        $col_list_quoted = implode('`,`', $cols_list);
                        $sql = "INSERT INTO `$target_table` (`$col_list_quoted`) VALUES ($placeholders)";
                        $db->execute($sql, array_values($data));
                        set_flash_message('notice', "Registro agregado en $target_table.");
                    } else {
                        set_flash_message('error', "No se recibieron datos para agregar.");
                    }
                }

                // 4. Edit
                if ($action === 'edit' && $pk_value !== null) {
                    if (empty($data)) {
                           set_flash_message('notice', "Nada que actualizar.");
                    } else {
                        $sets = array_map(fn($c) => "`$c` = ?", array_keys($data));
                        $sql = "UPDATE `$target_table` SET " . implode(',', $sets) . " WHERE `$pk_target` = ?";
                        $params = array_values($data);
                        $params[] = $pk_value;
                        $db->execute($sql, $params);
                        set_flash_message('notice', "Registro actualizado en $target_table.");
                    }
                }
            }
        } catch (\PDOException $e) {
            error_log("CRUD Error: " . $e->getMessage());
            set_flash_message('error', "Error de base de datos. Detalles en logs.");
        }
    }
    redirect_exit("index.php?tabla=" . urlencode($target_table));
}

// -----------------------------------------------------------------------------
// * NUEVA SECCIÓN: MANEJO DE EXPORTACIÓN (PDF/XLSX)
// -----------------------------------------------------------------------------

function handle_export_request(Database $db) {
    if (!isset($_GET['export']) || !isset($_GET['table'])) {
        return;
    }

    // SANITIZACIÓN DE ENTRADA
    $export_format = strtolower(filter_input(INPUT_GET, 'export', FILTER_SANITIZE_STRING));
    $target_table = esc_table(filter_input(INPUT_GET, 'table', FILTER_SANITIZE_STRING));

    if (!in_array($target_table, VALID_TABLES)) {
        die("Error: Tabla no válida para exportar.");
    }
    
    try {
        // 1. Obtener datos y columnas
        $data = $db->select("SELECT * FROM `$target_table`");
        $cols = $db->getColumns($target_table);
        $filename = "Reporte_" . ucfirst($target_table) . "_" . date('Ymd_His');

        if (empty($data)) {
            die("No hay datos para exportar en la tabla: $target_table");
        }
        
        // 2. Procesar exportación según el formato
        if ($export_format === 'xlsx') {
            // --- EXCEL (CSV BÁSICO compatible con Excel) ---
            
            // Establecer cabeceras para descarga de archivo CSV
            header('Content-Type: text/csv; charset=utf-8'); // Asegura codificación UTF-8
            header("Content-Disposition: attachment; filename=\"$filename.csv\"");
            
            $output = fopen('php://output', 'w');
            
            // AGREGA: UTF-8 BOM para que Excel detecte correctamente la codificación. ¡Esto es clave para las tildes!
            fputs($output, "\xEF\xBB\xBF");
            
            // Escribir encabezados
            $header_row = array_map('ucfirst', $cols);
            fputcsv($output, $header_row);

            // Escribir datos
            foreach ($data as $row) {
                $row_data = [];
                foreach ($cols as $col) {
                    $value = (string)($row[$col] ?? '');
                    if ($col === PASS_COLUMN) {
                        $row_data[] = '***HASHED***';
                    } else if (strlen($value) > 100) {
                        $row_data[] = substr($value, 0, 100) . '...';
                    } else {
                         // Usar la función de saneamiento para evitar problemas en CSV
                         $row_data[] = html_entity_decode($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                    }
                }
                fputcsv($output, $row_data);
            }
            fclose($output);
            exit;

        } elseif ($export_format === 'pdf') {
            // --- PDF (Simulación para que el navegador imprima con el nombre de archivo correcto) ---
            
            // Generamos una página HTML simple que se abre en una nueva ventana.
            // El usuario deberá usar la función "Imprimir" del navegador para guardar como PDF.
            
            $html_content = "
                <!DOCTYPE html><html><head><title>Reporte de " . h(ucfirst($target_table)) . "</title>
                <meta charset='utf-8'>
                <style>
                    body{font-family:sans-serif; margin: 30px;} 
                    table{width:100%; border-collapse:collapse; margin-top: 20px;} 
                    th,td{border:1px solid #ccc; padding:8px; text-align:left;} 
                    th{background-color:#f0f0f0;}
                </style>
                </head><body>
                <h1>Reporte de " . h(ucfirst($target_table)) . "</h1>
                <p>Generado el: " . date('Y-m-d H:i:s') . "</p>
                <table><thead><tr>";
            foreach ($cols as $c) { $html_content .= "<th>" . h(ucfirst($c)) . "</th>"; }
            $html_content .= "</tr></thead><tbody>";
            
            foreach ($data as $row) {
                $html_content .= "<tr>";
                foreach ($cols as $c) {
                    $v = (string)($row[$c] ?? '');
                    $display_v = ($c === PASS_COLUMN) ? '***HASHED***' : h($v);
                    // Límite para evitar campos de texto muy largos que desordenan el PDF
                    if (strlen($display_v) > 100) {
                        $display_v = substr($display_v, 0, 100) . '...';
                    }
                    $html_content .= "<td>" . $display_v . "</td>"; 
                }
                $html_content .= "</tr>";
            }
            $html_content .= "</tbody></table>
                <script>window.print();</script>
                </body></html>";

            // Enviamos el HTML para que el navegador lo muestre e inicie la impresión.
            header('Content-Type: text/html; charset=utf-8');
            echo $html_content;
            exit;
            
        } else {
            die("Formato de exportación '$export_format' no soportado.");
        }
        
    } catch (\Exception $e) {
        error_log("Export Error: " . $e->getMessage());
        die("Error al generar el reporte: " . $e->getMessage());
    }
}


// -----------------------------------------------------------------------------
// VII. PREPARACIÓN DE DATOS PARA DASHBOARD
// -----------------------------------------------------------------------------

// Ejecutar CRUD y Exportación si hay peticiones
handle_crud_request($db);
handle_export_request($db);


// Obtener tabla actual
$table_input = filter_input(INPUT_GET, 'tabla', FILTER_SANITIZE_STRING) ?? 'usuarios';
$table = esc_table($table_input);
if (!in_array($table, VALID_TABLES)) $table = 'usuarios';

// Cargar datos
$pk = 'id';
$cols = ['id', 'columna'];
$rows = [];
$stats = array_fill_keys(VALID_TABLES, 0);

try {
    $pk = $db->getPrimaryKey($table);
    $cols = $db->getColumns($table);
    $rows = $db->select("SELECT * FROM `$table`");
    
    // Stats: counts para el sidebar
    foreach (VALID_TABLES as $t) {
        $tEsc = esc_table($t);
        $r = $db->select("SELECT COUNT(*) AS c FROM `$tEsc`")[0] ?? ['c' => 0];
        $stats[$t] = intval($r['c']);
    }
} catch (\Exception $e) {
    error_log("Dashboard Data Error: " . $e->getMessage());
    $flash = ['type' => 'error', 'message' => 'Hubo un error al cargar los datos de la tabla.'];
}

// Separar mensajes flash para notificaciones
$notice = $flash && $flash['type'] === 'notice' ? $flash['message'] : null;
$error = $flash && $flash['type'] === 'error' ? $flash['message'] : null;

$dashboard_video = VIDEO_DASHBOARD_CDN;
?>
<!doctype html>
<html lang="es">
<head>
    <meta charset="utf-8">
    <title>VIBRA • Dashboard</title>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.1/dist/css/bootstrap.min.css" rel="stylesheet">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons@1.11.3/font/bootstrap-icons.css">
    <link rel="stylesheet" href="https://cdn.datatables.net/1.13.6/css/jquery.dataTables.min.css">
    <style>
        :root {
            --accent: #7c3aed;
            --accent2: #06b6d4;
            --glass: rgba(255,255,255,0.06);
        }
        body { background: linear-gradient(120deg,#0f172a, #0b1220); color:#e6eef8; font-family: Inter, Poppins, sans-serif; min-height:100vh;}
        .sidebar { background: linear-gradient(180deg, rgba(255,255,255,0.03), rgba(255,255,255,0.02)); min-height:100vh; border-right:1px solid rgba(255,255,255,0.03); }
        .brand { font-weight:800; color:var(--accent); font-size:20px; }
        a.nav-link { color: #cfe9ff; border-radius:8px; padding:10px; }
        a.nav-link.active, a.nav-link:hover { background: linear-gradient(90deg,var(--accent),var(--accent2)); color:#021024; font-weight:700; transform:translateX(6px); box-shadow:0 6px 20px rgba(6,182,212,0.08); }
        .card-glass { background: linear-gradient(180deg, rgba(255,255,255,0.03), rgba(255,255,255,0.02)); border-radius:12px; border:1px solid rgba(255,255,255,0.04); box-shadow:0 8px 40px rgba(2,6,23,0.6); padding:12px; }
        .stat { font-size:28px; font-weight:700; color: #fff; }
        .muted { color: rgba(230,238,248,0.6); }
        .table thead th { background: rgba(255,255,255,0.04); color: #fff; border-bottom: 1px solid rgba(255,255,255,0.02); }
        .table tbody tr { transition: transform .18s ease, box-shadow .18s ease, background .18s ease; }
        .table tbody tr:hover { transform: translateY(-6px); box-shadow: 0 14px 40px rgba(2,6,23,0.5); background: rgba(124,58,237,0.06); }
        .btn-accent { background: linear-gradient(90deg,var(--accent),var(--accent2)); border:none; color:#021024; font-weight:700; }
        .video-banner { width:100%; height:220px; object-fit:cover; border-radius:12px; display:block; border:1px solid rgba(255,255,255,0.04); }
        footer.small { color: rgba(230,238,248,0.6); }
        .truncate { max-width:300px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; display:inline-block; vertical-align:middle; }
        /* Add button animations */
        .btn-floating { border-radius:50px; padding:10px 14px; box-shadow:0 8px 30px rgba(2,6,23,0.5); transition: transform .18s ease; }
        .btn-floating:hover { transform:translateY(-6px) scale(1.03); }
        /* Modal field animations */
        .modal .form-control { transition: transform .15s ease, box-shadow .15s ease; }
        .fade-up { transform: translateY(12px); opacity:0; animation:fadeUp .4s forwards; }
        @keyframes fadeUp { to { transform:none; opacity:1; } }

        /* REGLAS DE IMPRESIÓN */
        @media print {
            /* Oculta elementos que no deben imprimirse */
            .sidebar, .video-banner, .btn-floating, #btnRefresh, .table tbody td:last-child, .modal, .toast, .alert, .row:has(.stat), .dropdown-toggle {
                display: none !important; 
            }
            /* Mostrar solo la tabla y el título */
            body {
                background: #fff !important; 
                color: #000 !important;
                margin: 0;
                padding: 0;
                min-height: auto !important;
            }
            main {
                padding: 20px !important; 
                margin-left: 0 !important;
                flex-grow: 1;
                width: 100%;
            }
            .container-fluid .row {
                display: block !important;
            }
            /* Estilos de la tabla para la impresión */
            .card-glass {
                background: none !important;
                border: none !important;
                box-shadow: none !important;
                padding: 0 !important;
            }
            .table {
                color: #000 !important;
                width: 100% !important;
                border-collapse: collapse;
            }
            .table thead th {
                background: #eee !important;
                color: #000 !important;
                border: 1px solid #999;
            }
            .table tbody td {
                border: 1px solid #999;
            }
            .table tbody tr {
                transition: none !important;
            }
            .table tbody tr:hover {
                transform: none !important;
                box-shadow: none !important;
                background: none !important;
            }
            /* Mostrar el título de la tabla */
            .d-flex.justify-content-between.align-items-center.mb-3 {
                display: block !important;
                border-bottom: 2px solid #000;
                margin-bottom: 10px !important;
                padding-bottom: 5px;
            }
            .d-flex.justify-content-between.align-items-center.mb-3 > div:last-child {
                display: none !important;
            }
        }
    </style>
</head>
<body>
<div class="container-fluid">
    <div class="row">
        <aside class="col-md-2 sidebar p-3">
            <div class="mb-4">
                <div class="brand"><i class="bi bi-music-note-beamed"></i> VIBRA</div>
                <div class="muted">Admin Panel</div>
            </div>

            <nav class="nav flex-column">
                <?php foreach (VALID_TABLES as $t): ?>
                    <a class="nav-link <?php if ($t === $table) echo 'active'; ?>" href="?tabla=<?php echo urlencode($t); ?>">
                        <i class="bi bi-table"></i> <?php echo h(ucfirst($t)); ?>
                        <span class="badge bg-white text-dark float-end"><?php echo $stats[$t] ?? 0; ?></span>
                    </a>
                <?php endforeach; ?>
            </nav>

            <div class="mt-4">
                <a href="?logout=1" class="btn btn-danger w-100"><i class="bi bi-door-closed"></i> Cerrar sesión</a>
            </div>

            <div class="mt-4">
                <small class="muted">Usuario:</small>
                <div><?php echo h($_SESSION['user_name'] ?? $_SESSION['user_email']); ?></div>
            </div>
        </aside>

        <main class="col-md-10 p-4">
            <div class="d-flex justify-content-between align-items-center mb-3">
                <div>
                    <h2 class="mb-0"><?php echo h(ucfirst($table)); ?></h2>
                    <div class="muted">Panel de administración • VIBRA</div>
                </div>

                <div>
                    <button id="btnAdd" class="btn btn-accent btn-floating"><i class="bi bi-plus-circle"></i> Agregar</button>
                    
                    <div class="btn-group ms-2">
                        <button type="button" class="btn btn-info btn-floating dropdown-toggle" data-bs-toggle="dropdown" aria-expanded="false">
                            <i class="bi bi-file-earmark-bar-graph"></i> Reportes
                        </button>
                        <ul class="dropdown-menu dropdown-menu-dark">
                            <li><a class="dropdown-item" href="#" onclick="exportData('pdf')"><i class="bi bi-file-pdf"></i> Exportar a PDF (Imprimir)</a></li>
                            <li><a class="dropdown-item" href="#" onclick="exportData('xlsx')"><i class="bi bi-file-earmark-excel"></i> Exportar a Excel (CSV)</a></li>
                            <li><hr class="dropdown-divider"></li>
                            <li><a class="dropdown-item" href="#" onclick="window.print()"><i class="bi bi-printer"></i> Imprimir Tabla Actual</a></li>
                        </ul>
                    </div>
                    <button id="btnRefresh" class="btn btn-outline-light ms-2" onclick="location.reload()"><i class="bi bi-arrow-clockwise"></i> Refrescar</button>
                </div>
            </div>

            <div class="mb-4 card-glass p-3">
                <video class="video-banner" autoplay muted loop playsinline>
                    <source src="<?php echo h($dashboard_video); ?>" type="video/mp4">
                    Tu navegador no soporta video.
                </video>
            </div>

            <?php if ($notice): ?><div class="alert alert-success"><?php echo h($notice); ?></div><?php endif; ?>
            <?php if ($error): ?><div class="alert alert-danger"><?php echo h($error); ?></div><?php endif; ?>

            <div class="row mb-4">
                <?php foreach (VALID_TABLES as $t): ?>
                    <div class="col-md-2 col-6 mb-3">
                        <div class="card card-glass">
                            <div class="p-3">
                                <div class="muted"><?php echo h(ucfirst($t)); ?></div>
                                <div class="stat"><?php echo $stats[$t]; ?></div>
                            </div>
                        </div>
                    </div>
                <?php endforeach; ?>
                <div class="col-md-4 col-12 mb-3">
                    <div class="card card-glass">
                        <div class="p-3">
                            <div class="muted">Usuario actual</div>
                            <div class="stat"><?php echo h($_SESSION['user_name'] ?? $_SESSION['user_email']); ?></div>
                            <div class="muted">Correo: <?php echo h($_SESSION['user_email']); ?></div>
                        </div>
                    </div>
                </div>
            </div>

            <div class="card-glass p-3">
                <div class="table-responsive">
                    <table id="mainTable" class="table align-middle table-hover" style="width:100%">
                        <thead>
                            <tr>
                                <?php foreach ($cols as $c): ?>
                                    <th><?php echo h($c); ?></th>
                                <?php endforeach; ?>
                                <th>Acciones</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($rows)): ?>
                                <tr><td colspan="<?php echo count($cols) + 1; ?>" class="text-center muted">No hay registros.</td></tr>
                            <?php else: ?>
                                <?php foreach ($rows as $r): ?>
                                    <tr data-row='<?php echo json_encode($r, JSON_HEX_APOS|JSON_HEX_QUOT); ?>'>
                                        <?php foreach ($cols as $c): ?>
                                            <td title="<?php echo h($r[$c] ?? ''); ?>">
                                                <?php
                                                    $v = (string)($r[$c] ?? '');
                                                    if (mb_strlen($v) > 80) {
                                                        echo '<span class="truncate">' . h(mb_substr($v,0,80)) . '…</span>';
                                                    } else {
                                                        echo h($v);
                                                    }
                                                ?>
                                            </td>
                                        <?php endforeach; ?>
                                        <td>
                                            <button class="btn btn-sm btn-outline-light btn-edit" type="button">✏️</button>

                                            <form method="POST" style="display:inline;" onsubmit="return confirm('¿Eliminar este registro?');">
                                                <input type="hidden" name="csrf_token" value="<?php echo h($CSRF_TOKEN); ?>">
                                                <input type="hidden" name="action" value="delete">
                                                <input type="hidden" name="table" value="<?php echo h($table); ?>">
                                                <input type="hidden" name="id" value="<?php echo h($r[$pk] ?? ''); ?>">
                                                <button class="btn btn-sm btn-outline-danger" type="submit">🗑️</button>
                                            </form>

                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            <?php endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <footer class="mt-4 small">VIBRA • Administración — <?php echo date('Y'); ?></footer>
        </main>
    </div>
</div>

<div class="modal fade" id="crudModal" tabindex="-1">
    <div class="modal-dialog modal-lg modal-dialog-centered">
        <div class="modal-content">
            <form id="crudForm" method="POST">
                <input type="hidden" name="csrf_token" value="<?php echo h($CSRF_TOKEN); ?>">
                <input type="hidden" name="table" id="form_table" value="<?php echo h($table); ?>">
                <input type="hidden" name="action" id="form_action" value="">
                <input type="hidden" name="id" id="form_id" value="">
                <div class="modal-header">
                    <h5 class="modal-title" id="modalTitle">Agregar registro</h5>
                    <button type="button" class="btn-close" data-bs-dismiss="modal"></button>
                </div>
                <div class="modal-body">
                    <div class="row" id="modalFields"></div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn btn-secondary" data-bs-dismiss="modal">Cancelar</button>
                    <button type="submit" class="btn btn-accent">Guardar</button>
                </div>
            </form>
        </div>
    </div>
</div>

<div class="position-fixed bottom-0 end-0 p-3" style="z-index:1055">
    <div id="liveToast" class="toast" role="status" aria-live="polite" aria-atomic="true">
        <div class="toast-header">
            <strong class="me-auto">VIBRA</strong>
            <small>ahora</small>
            <button type="button" class="btn-close ms-2 mb-1" data-bs-dismiss="toast" aria-label="Cerrar"></button>
        </div>
        <div class="toast-body" id="toastBody">Acción completada</div>
    </div>
</div>

<script src="https://code.jquery.com/jquery-3.7.1.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.1/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://cdn.datatables.net/1.13.6/js/jquery.dataTables.min.js"></script>
<script>
const table = "<?php echo addslashes($table); ?>";
const cols = <?php echo json_encode($cols); ?>;
const pk = "<?php echo addslashes($pk); ?>";
const csrf = "<?php echo addslashes($CSRF_TOKEN); ?>";

// Función de Exportación agregada
function exportData(format) {
    const url = `index.php?export=${format}&table=${encodeURIComponent(table)}`;
    
    if (format === 'pdf') {
        // Para PDF, abrimos una nueva ventana/pestaña y la función print() se llama desde el HTML generado.
        window.open(url, '_blank');
    } else {
        // Para Excel (CSV), simplemente redirigimos el navegador para iniciar la descarga.
        window.location.href = url;
    }
}

$(document).ready(function(){
    // Initialize DataTable with options and smooth transitions
    let dt = $('#mainTable').DataTable({
        responsive: true,
        language: {
            search: "Buscar:",
            lengthMenu: "Mostrar _MENU_ registros",
            info: "Mostrando _START_ a _END_ de _TOTAL_ registros",
            paginate: { next: '>', previous: '<' }
        },
        pageLength: 10,
        order: [],
        drawCallback: function() {
            // add gentle fade-in to rows
            $('#mainTable tbody tr').css({opacity:0, transform:'translateY(8px)'}).animate({opacity:1, top:0, transform:'translateY(0px)'}, 220);
        }
    });

    // Add button
    $('#btnAdd').on('click', function(){
        openModal('add');
    });

    // Edit buttons
    $(document).on('click', '.btn-edit', function(){
        const tr = $(this).closest('tr');
        // Manejar el caso de que data-row esté vacío o no sea JSON válido
        let data;
        try {
            data = JSON.parse(tr.attr('data-row'));
        } catch (e) {
            console.error("Error parsing JSON data-row:", e);
            alert("Error al cargar los datos del registro.");
            return;
        }
        openModal('edit', data);
    });

    // Form submit validation (basic)
    $('#crudForm').on('submit', function(e){
        const action = $('#form_action').val();
        if (!action) { e.preventDefault(); alert('Acción no especificada.'); return false; }
        // simple client-side required check
        let ok = true;
        $('#modalFields').find('input,textarea,select').each(function(){
            const req = $(this).attr('required');
            if (req && $(this).val().trim() === '') { ok = false; $(this).addClass('is-invalid'); }
            else $(this).removeClass('is-invalid');
        });
        if (!ok) { e.preventDefault(); alert('Por favor completa los campos requeridos.'); return false; }
    });

    // show server notices via toast
    <?php if ($notice || $error): ?>
        const toastEl = document.getElementById('liveToast');
        const toast = new bootstrap.Toast(toastEl);
        document.getElementById('toastBody').textContent = <?php echo json_encode($notice ?? $error); ?>;
        toastEl.classList.remove('bg-success', 'bg-danger');
        toastEl.classList.add(<?php echo json_encode($notice ? 'text-bg-success' : 'text-bg-danger'); ?>);
        toast.show();
    <?php endif; ?>

});

function openModal(mode, data = null) {
    $('#modalFields').html('');
    $('#form_action').val(mode);
    $('#form_table').val(table);
    $('#form_id').val(data ? data[pk] : '');
    $('#modalTitle').text(mode === 'add' ? `Agregar a ${table}` : `Editar registro en ${table}`);

    let fieldHtml = '';
    const isEdit = mode === 'edit';
    let delay = 0;

    cols.forEach(col => {
        if (col === pk && isEdit) return; // Primary Key no editable

        const value = isEdit ? (data[col] ?? '') : '';
        const required = col !== pk && col !== 'fecha_creacion' ? 'required' : '';
        const type = col === 'correo' ? 'email' : (col === 'pass' ? 'password' : 'text');
        const placeholder = col === 'pass' && isEdit ? 'Dejar vacío para no cambiar' : '';
        const label = col === 'pass' ? 'Contraseña' : col.replace(/_/g, ' ');

        // Si es edición y el campo es 'pass', no es requerido.
        const actualRequired = (col === 'pass' && isEdit) ? '' : required;

        fieldHtml += `
            <div class="col-md-6 fade-up" style="animation-delay:${delay}s;">
                <div class="mb-3">
                    <label class="form-label muted">${label.charAt(0).toUpperCase() + label.slice(1)} ${actualRequired?'*':''}</label>
                    <input 
                        type="${type}" 
                        name="${col}" 
                        class="form-control" 
                        value="${h(value)}"
                        placeholder="${h(placeholder)}"
                        ${actualRequired}
                        ${col === pk ? 'readonly' : ''}
                    >
                </div>
            </div>
        `;
        delay += 0.05;
    });

    $('#modalFields').html(fieldHtml);
    new bootstrap.Modal(document.getElementById('crudModal')).show();
}

function h(s) {
    // Manejo de null/undefined
    if (s === null || s === undefined) return ''; 
    s = String(s); // Convertir a string
    return s.replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#039;');
}
</script>
</body>
</html>