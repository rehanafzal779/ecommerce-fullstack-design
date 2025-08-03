<?php
session_start();
include 'includes/config.php'; // Database connection

// Enable error reporting for debugging (remove in production)
ini_set('display_errors', 1);
ini_set('display_startup_errors', 1);
error_reporting(E_ALL);

// Initialize messages
$message = '';
$message_type = 'error';

// Prevent output before headers
ob_start();

// Generate CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Rate limiting settings
$maxAttempts = 5;
$lockoutTime = 15 * 60; // 15 minutes in seconds

if ($_SERVER['REQUEST_METHOD'] == 'POST') {
    // Validate CSRF token
    if (!isset($_POST['csrf_token']) || $_POST['csrf_token'] !== $_SESSION['csrf_token']) {
        $message = "Invalid CSRF token.";
        error_log("Login failed: Invalid CSRF token for email: " . ($_POST['email'] ?? 'unknown'));
    } else {
        $email = filter_var(trim($_POST['email']), FILTER_SANITIZE_EMAIL);
        $password = trim($_POST['password']);
        $remember = isset($_POST['remember']) && $_POST['remember'] === 'on';

        // Validate inputs
        if (empty($email) || empty($password)) {
            $message = "Please enter both email and password.";
            error_log("Login failed: Email or password empty.");
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $message = "Please enter a valid email address.";
            error_log("Login failed: Invalid email format - $email");
        } else {
            // Check login attempts for rate limiting
            $sql = "SELECT COUNT(*) as attempts FROM login_attempts WHERE email = ? AND attempt_time > NOW() - INTERVAL 15 MINUTE";
            $stmt = $conn->prepare($sql);
            $stmt->bind_param("s", $email);
            $stmt->execute();
            $attempts = $stmt->get_result()->fetch_assoc()['attempts'];
            $stmt->close();

            if ($attempts >= $maxAttempts) {
                $message = "Too many login attempts. Please try again after 15 minutes.";
                error_log("Login failed: Too many attempts for email: $email");
            } else {
                // Check Admin (hardcoded)
                if (strtolower($email) === 'admin@gmail.com' && $password === 'admin123') {
                    session_regenerate_id(true);
                    $_SESSION['admin_id'] = 1;
                    $_SESSION['role'] = 'admin';
                    if ($remember) {
                        setcookie('admin_id', 1, time() + 30 * 24 * 3600, '/', '', true, true);
                    }
                    error_log("Hardcoded admin login successful for email: $email");
                    error_log("Session data: " . print_r($_SESSION, true));
                    ob_end_clean();
                    header("Location: http://localhost/ecommerce/admin/admin.php");
                    exit();
                }

                // Check Admin (via database)
                $sql = "SELECT id, password FROM admins WHERE LOWER(email) = LOWER(?)";
                $stmt = $conn->prepare($sql);
                if (!$stmt) {
                    $message = "Database error: " . $conn->error;
                    error_log("Admin query preparation failed: " . $conn->error);
                } else {
                    $stmt->bind_param("s", $email);
                    $stmt->execute();
                    $result = $stmt->get_result();
                    $admin = $result->fetch_assoc();
                    if ($admin && password_verify($password, $admin['password'])) {
                        session_regenerate_id(true);
                        $_SESSION['admin_id'] = $admin['id'];
                        $_SESSION['role'] = 'admin';
                        if ($remember) {
                            setcookie('admin_id', $admin['id'], time() + 30 * 24 * 3600, '/', '', true, true);
                        }
                        error_log("Database admin login successful for email: $email");
                        $stmt->close();
                        ob_end_clean();
                        header("Location: http://localhost/ecommerce/admin/admin.php");
                        exit();
                    } else {
                        error_log("Password verification failed for admin email: $email");
                        if ($admin) error_log("Stored hash: " . $admin['password']);
                    }
                    $stmt->close();
                }

                // Check User (via database)
                $sql = "SELECT id, password, status FROM users WHERE LOWER(email) = LOWER(?)";
                $stmt = $conn->prepare($sql);
                if (!$stmt) {
                    $message = "Database error: " . $conn->error;
                    error_log("User query preparation failed: " . $conn->error);
                } else {
                    $stmt->bind_param("s", $email);
                    $stmt->execute();
                    $result = $stmt->get_result();
                    $user = $result->fetch_assoc();
                    if ($user) {
                        if ($user['status'] === 'Inactive') {
                            $message = "Your account is deactivated. Please contact support.";
                            error_log("Login failed: User account deactivated for email: $email");
                        } elseif (password_verify($password, $user['password'])) {
                            session_regenerate_id(true);
                            $_SESSION['user_id'] = $user['id'];
                            $_SESSION['role'] = 'user';
                            if ($remember) {
                                setcookie('user_id', $user['id'], time() + 30 * 24 * 3600, '/', '', true, true);
                            }
                            error_log("User login successful for email: $email");
                            $stmt->close();
                            ob_end_clean();
                            header("Location: http://localhost/ecommerce/user/user.php");
                            exit();
                        } else {
                            $message = "Password is incorrect.";
                            error_log("Password verification failed for user email: $email");
                            error_log("Stored hash: " . $user['password']);
                        }
                    }
                    $stmt->close();
                }

                // Check Seller (via database)
                $sql = "SELECT id, password, status FROM sellers WHERE LOWER(email) = LOWER(?)";
                $stmt = $conn->prepare($sql);
                if (!$stmt) {
                    $message = "Database error: " . $conn->error;
                    error_log("Seller query preparation failed: " . $conn->error);
                } else {
                    $stmt->bind_param("s", $email);
                    $stmt->execute();
                    $result = $stmt->get_result();
                    $seller = $result->fetch_assoc();
                    if ($seller) {
                        if ($seller['status'] === 'Inactive') {
                            $message = "Your account is deactivated. Please contact support.";
                            error_log("Login failed: Seller account deactivated for email: $email");
                        } elseif (password_verify($password, $seller['password'])) {
                            session_regenerate_id(true);
                            $_SESSION['seller_id'] = $seller['id'];
                            $_SESSION['role'] = 'seller';
                            if ($remember) {
                                setcookie('seller_id', $seller['id'], time() + 30 * 24 * 3600, '/', '', true, true);
                            }
                            error_log("Seller login successful for email: $email");
                            $stmt->close();
                            ob_end_clean();
                            header("Location: http://localhost/ecommerce/seller/seller.php");
                            exit();
                        } else {
                            $message = "Password is incorrect.";
                            error_log("Password verification failed for seller email: $email");
                            error_log("Stored hash: " . $seller['password']);
                        }
                    }
                    $stmt->close();
                }

                // Log failed attempt for rate limiting
                $sql = "INSERT INTO login_attempts (email) VALUES (?)";
                $stmt = $conn->prepare($sql);
                $stmt->bind_param("s", $email);
                $stmt->execute();
                $stmt->close();

                // If no match is found in any table, set error message
                if (empty($message)) {
                    $message = "Email not found.";
                    error_log("No account found with email: $email");
                }
            }
        }
    }
}

// Check for remembered login
if (!isset($_SESSION['user_id']) && !isset($_SESSION['admin_id']) && !isset($_SESSION['seller_id'])) {
    if (isset($_COOKIE['user_id'])) {
        $_SESSION['user_id'] = (int)$_COOKIE['user_id'];
        $_SESSION['role'] = 'user';
        ob_end_clean();
        header("Location: http://localhost/ecommerce/user/user.php");
        exit();
    } elseif (isset($_COOKIE['admin_id'])) {
        $_SESSION['admin_id'] = (int)$_COOKIE['admin_id'];
        $_SESSION['role'] = 'admin';
        ob_end_clean();
        header("Location: http://localhost/ecommerce/admin/admin.php");
        exit();
    } elseif (isset($_COOKIE['seller_id'])) {
        $_SESSION['seller_id'] = (int)$_COOKIE['seller_id'];
        $_SESSION['role'] = 'seller';
        ob_end_clean();
        header("Location: http://localhost/ecommerce/seller/seller.php");
        exit();
    }
}

ob_end_clean();
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="description" content="Login to AWIT Shop for users, sellers, and admins">
    <title>AWIT Shop - Login</title>
    <link rel="icon" href="favicon.ico" type="image/x-icon">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <style>
        :root {
            --primary-color: #ffd700;
            --dark-bg: #121212;
            --card-bg: #1c1c1c;
            --text-color: #ffffff;
            --error-bg: #e63946;
            --success-bg: #2a9d8f;
            --accent-color: #ffca28;
            --input-bg: #252525;
        }

        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Poppins', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
        }

        body {
            background: linear-gradient(135deg, var(--dark-bg), #1c1c1c);
            color: var(--text-color);
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            overflow-x: hidden;
            position: relative;
            animation: fadeIn 0.8s ease-in-out;
        }

        .container {
            max-width: 900px;
            padding: 1rem;
        }

        .logo-container {
            text-align: center;
            margin-bottom: 1.5rem;
        }

        .logo-text {
            font-size: 3.5rem;
            font-weight: 800;
            color: var(--primary-color);
            text-transform: uppercase;
            letter-spacing: 3px;
            text-decoration: none;
            transition: transform 0.3s ease, text-shadow 0.3s ease;
            animation: textGlow 1.8s ease-in-out infinite alternate;
            display: inline-flex;
            align-items: center;
            gap: 0.5rem;
        }

        .logo-text i {
            font-size: 2rem;
        }

        .logo-text:hover {
            transform: scale(1.03);
            text-shadow: 0 0 15px var(--accent-color);
        }

        .login-container {
            background: var(--card-bg);
            padding: 2rem 1.5rem;
            border-radius: 12px;
            box-shadow: 0 8px 20px rgba(0, 0, 0, 0.5);
            animation: slideUp 0.8s ease-in-out;
            max-width: 380px;
            width: 100%;
            border: 1px solid rgba(255, 215, 0, 0.1);
        }

        h2 {
            font-size: 1.8rem;
            font-weight: 700;
            color: var(--primary-color);
            text-align: center;
            margin-bottom: 1.2rem;
        }

        .form-group {
            margin-bottom: 1rem;
            position: relative;
        }

        label {
            font-weight: 500;
            font-size: 0.85rem;
            color: var(--text-color);
            display: block;
            margin-bottom: 0.3rem;
        }

        .input-group {
            position: relative;
        }

        input {
            width: 100%;
            padding: 0.7rem 1rem;
            border: 2px solid transparent;
            border-radius: 6px;
            background: var(--input-bg);
            color: var(--text-color);
            font-size: 0.9rem;
            transition: all 0.3s ease;
        }

        input:focus {
            border-color: var(--primary-color);
            box-shadow: 0 0 6px rgba(255, 215, 0, 0.3);
            outline: none;
            background: #2e2e2e;
        }

        input:valid:not(:placeholder-shown) {
            border-color: var(--success-bg);
        }

        input:invalid:not(:placeholder-shown) {
            border-color: var(--error-bg);
        }

        .input-group .fa-eye, .input-group .fa-eye-slash {
            position: absolute;
            right: 10px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--primary-color);
            cursor: pointer;
            font-size: 0.9rem;
            transition: color 0.3s ease;
        }

        .input-group .fa-eye:hover, .input-group .fa-eye-slash:hover {
            color: var(--accent-color);
        }

        .form-text {
            color: var(--error-bg);
            font-size: 0.75rem;
            margin-top: 0.2rem;
            display: none;
        }

        .form-text.show {
            display: block;
        }

        .form-check {
            margin: 0.8rem 0;
            display: flex;
            align-items: center;
        }

        .form-check-input {
            margin-right: 0.5rem;
            width: 1rem;
            height: 1rem;
            background-color: var(--input-bg);
            border: 1px solid var(--primary-color);
            cursor: pointer;
        }

        .form-check-input:checked {
            background-color: var(--primary-color);
            border-color: var(--primary-color);
        }

        .form-check-label {
            font-weight: 500;
            font-size: 0.8rem;
            color: var(--text-color);
            cursor: pointer;
        }

        .btn {
            width: 100%;
            padding: 0.8rem;
            border: none;
            border-radius: 6px;
            background: linear-gradient(135deg, var(--primary-color), var(--accent-color));
            color: #000;
            font-size: 0.95rem;
            font-weight: 600;
            cursor: pointer;
            transition: all 0.3s ease;
            display: flex;
            align-items: center;
            justify-content: center;
            margin-top: 0.5rem;
            margin-bottom: 0.8rem;
        }

        .btn:hover {
            background: linear-gradient(135deg, var(--accent-color), var(--primary-color));
            transform: translateY(-2px);
            box-shadow: 0 6px 12px rgba(255, 215, 0, 0.3);
        }

        .btn:disabled {
            opacity: 0.65;
            cursor: not-allowed;
            transform: none;
        }

        .spinner {
            display: none;
            width: 18px;
            height: 18px;
            border: 3px solid #fff;
            border-top-color: transparent;
            border-radius: 50%;
            animation: spin 1s linear infinite;
            margin-left: 8px;
        }

        .btn-loading .spinner {
            display: inline-block;
        }

        .register-btn, .register-seller-btn {
            width: 100%;
            padding: 0.7rem;
            border-radius: 6px;
            font-size: 0.9rem;
            font-weight: 600;
            text-align: center;
            text-decoration: none;
            transition: all 0.3s ease;
            margin-bottom: 0.5rem;
        }

        .register-btn {
            background: var(--success-bg);
            color: #fff;
        }

        .register-btn:hover {
            background: #248b81;
            transform: translateY(-2px);
            box-shadow: 0 4px 8px rgba(42, 157, 143, 0.3);
        }

        .register-seller-btn {
            background: #e76f51;
            color: #fff;
        }

        .register-seller-btn:hover {
            background: #d65f41;
            transform: translateY(-2px);
            box-shadow: 0 4px 8px rgba(231, 111, 81, 0.3);
        }

        .card-footer {
            text-align: center;
            margin-top: 1rem;
        }

        .card-footer a {
            color: var(--primary-color);
            text-decoration: none;
            font-size: 0.8rem;
            transition: color 0.3s ease;
        }

        .card-footer a:hover {
            color: var(--accent-color);
            text-decoration: underline;
        }

        /* Toast Notification */
        .toast-container {
            position: fixed;
            top: 10px;
            right: 10px;
            z-index: 1050;
            min-width: 260px;
        }

        .toast {
            background: var(--card-bg);
            color: var(--text-color);
            border: none;
            border-radius: 6px;
            box-shadow: 0 4px 8px rgba(0, 0, 0, 0.4);
        }

        .toast-header {
            background: var(--error-bg);
            color: #fff;
            border-bottom: none;
            padding: 0.5rem 0.8rem;
            font-size: 0.85rem;
        }

        .toast-success .toast-header {
            background: var(--success-bg);
        }

        .toast-body {
            padding: 0.6rem 0.8rem;
            display: flex;
            align-items: center;
            gap: 0.5rem;
            font-size: 0.8rem;
        }

        .toast-body i {
            font-size: 1rem;
        }

        /* Animations */
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(-15px); }
            to { opacity: 1; transform: translateY(0); }
        }

        @keyframes slideUp {
            from { transform: translateY(20px); opacity: 0; }
            to { transform: translateY(0); opacity: 1; }
        }

        @keyframes textGlow {
            0% { text-shadow: 0 0 8px var(--primary-color), 0 0 15px var(--primary-color); }
            100% { text-shadow: 0 0 15px var(--accent-color), 0 0 25px var(--accent-color); }
        }

        @keyframes spin {
            to { transform: rotate(360deg); }
        }

        /* Responsive Design */
        @media (min-width: 992px) {
            .login-container {
                padding: 2.5rem 2rem;
            }
            .logo-text {
                font-size: 4rem;
            }
            h2 {
                font-size: 2rem;
            }
        }

        @media (max-width: 768px) {
            .logo-text {
                font-size: 2.8rem;
            }
            .logo-text i {
                font-size: 1.8rem;
            }
            .login-container {
                padding: 1.5rem;
                margin: 0.5rem;
            }
            h2 {
                font-size: 1.6rem;
            }
            .btn, .register-btn, .register-seller-btn {
                font-size: 0.9rem;
                padding: 0.7rem;
            }
            input {
                padding: 0.6rem 0.9rem;
                font-size: 0.85rem;
            }
        }

        @media (max-width: 480px) {
            .logo-text {
                font-size: 2.2rem;
            }
            .logo-text i {
                font-size: 1.4rem;
            }
            .login-container {
                padding: 1.2rem;
                max-width: 340px;
            }
            h2 {
                font-size: 1.4rem;
            }
            .btn, .register-btn, .register-seller-btn {
                font-size: 0.85rem;
                padding: 0.65rem;
            }
            input {
                padding: 0.55rem 0.8rem;
                font-size: 0.8rem;
            }
            .form-group {
                margin-bottom: 0.8rem;
            }
            .form-check {
                margin: 0.6rem 0;
            }
            label {
                font-size: 0.8rem;
            }
            .form-check-label {
                font-size: 0.75rem;
            }
            .card-footer a {
                font-size: 0.75rem;
            }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="row justify-content-center align-items-center min-vh-100">
            <div class="col-lg-5 col-md-6 logo-container">
                <a href="user/user.php" class="logo-text">
                    <i class="fas fa-shopping-bag"></i> AWIT Shop
                </a>
            </div>
            <div class="col-lg-5 col-md-6">
                <div class="login-container">
                    <h2>Login to Your Account</h2>
                    <form id="loginForm" action="login.php" method="post">
                        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
                        <div class="form-group">
                            <label for="email">Email Address</label>
                            <input type="email" id="email" name="email" placeholder="Enter your email" required aria-describedby="emailError">
                            <div id="emailError" class="form-text"></div>
                        </div>
                        <div class="form-group">
                            <label for="password">Password</label>
                            <div class="input-group">
                                <input type="password" id="password" name="password" placeholder="Enter your password" required aria-describedby="passwordError">
                                <i class="fas fa-eye" id="togglePassword"></i>
                            </div>
                            <div id="passwordError" class="form-text"></div>
                        </div>
                        <div class="form-check">
                            <input type="checkbox" class="form-check-input" id="remember" name="remember">
                            <label class="form-check-label" for="remember">Remember Me</label>
                        </div>
                        <button type="submit" class="btn" id="loginBtn">Login <span class="spinner"></span></button>
                        <a href="user/register.php" class="register-btn">Register as User</a>
                        <a href="seller/register.php" class="register-seller-btn">Register as Seller</a>
                    </form>
                    <div class="card-footer">
                        <a href="forgotpassword.php">Forgot Password?</a>
                    </div>
                </div>
            </div>
        </div>
    </div>

    <!-- Toast Container -->
    <div class="toast-container">
        <?php if ($message): ?>
            <div class="toast toast-<?php echo $message_type; ?>" role="alert" aria-live="assertive" aria-atomic="true">
                <div class="toast-header">
                    <strong class="me-auto"><?php echo $message_type === 'error' ? 'Error' : 'Success'; ?></strong>
                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="toast" aria-label="Close"></button>
                </div>
                <div class="toast-body">
                    <i class="fas <?php echo $message_type === 'error' ? 'fa-exclamation-circle' : 'fa-check-circle'; ?>"></i>
                    <?php echo htmlspecialchars($message); ?>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
    <script>
        document.addEventListener('DOMContentLoaded', () => {
            const form = document.getElementById('loginForm');
            const emailInput = document.getElementById('email');
            const passwordInput = document.getElementById('password');
            const emailError = document.getElementById('emailError');
            const passwordError = document.getElementById('passwordError');
            const loginBtn = document.getElementById('loginBtn');
            const togglePassword = document.getElementById('togglePassword');

            // Real-time validation
            emailInput.addEventListener('input', () => {
                const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
                if (!emailRegex.test(emailInput.value)) {
                    emailError.textContent = 'Please enter a valid email address.';
                    emailError.classList.add('show');
                } else {
                    emailError.textContent = '';
                    emailError.classList.remove('show');
                }
            });

            passwordInput.addEventListener('input', () => {
                if (passwordInput.value.length < 6) {
                    passwordError.textContent = 'Password must be at least 6 characters.';
                    passwordError.classList.add('show');
                } else {
                    passwordError.textContent = '';
                    passwordError.classList.remove('show');
                }
            });

            // Toggle password visibility
            togglePassword.addEventListener('click', () => {
                const type = passwordInput.type === 'password' ? 'text' : 'password';
                passwordInput.type = type;
                togglePassword.classList.toggle('fa-eye');
                togglePassword.classList.toggle('fa-eye-slash');
            });

            // Form submission
            form.addEventListener('submit', (e) => {
                const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
                if (!emailRegex.test(emailInput.value)) {
                    e.preventDefault();
                    emailError.textContent = 'Please enter a valid email address.';
                    emailError.classList.add('show');
                    return;
                }
                if (passwordInput.value.length < 6) {
                    e.preventDefault();
                    passwordError.textContent = 'Password must be at least 6 characters.';
                    passwordError.classList.add('show');
                    return;
                }

                loginBtn.disabled = true;
                loginBtn.classList.add('btn-loading');
            });

            // Initialize toasts
            const toasts = document.querySelectorAll('.toast');
            toasts.forEach(toast => {
                new bootstrap.Toast(toast).show();
                setTimeout(() => toast.remove(), 4000);
            });
        });
    </script>
</body>
</html>