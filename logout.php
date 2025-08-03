<?php
// Start the session
session_start();

// Include database connection
include 'includes/config.php';

// Initialize variables
$user_type = '';
$email = 'Unknown';
$duration_message = '';
$redirect_url = 'login.php'; // Single redirect for all user types (in ECOMMERCE folder)

// Determine the logged-in user type and fetch their email
$logout_time = time();
$user_id = null;

if (isset($_SESSION['admin_id'])) {
    $user_type = 'Admin';
    $user_id = $_SESSION['admin_id'];
    $login_time = isset($_SESSION['admin_login_time']) ? $_SESSION['admin_login_time'] : $logout_time;
    // Fetch admin email
    $query = "SELECT email FROM admins WHERE id = ?";
    $stmt = $conn->prepare($query);
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    if ($result->num_rows > 0) {
        $admin = $result->fetch_assoc();
        $email = $admin['email'];
    }
    $stmt->close();
} elseif (isset($_SESSION['seller_id'])) {
    $user_type = 'Seller';
    $user_id = $_SESSION['seller_id'];
    $login_time = isset($_SESSION['seller_login_time']) ? $_SESSION['seller_login_time'] : $logout_time;
    // Fetch seller email
    $query = "SELECT email FROM sellers WHERE id = ?";
    $stmt = $conn->prepare($query);
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    if ($result->num_rows > 0) {
        $seller = $result->fetch_assoc();
        $email = $seller['email'];
    }
    $stmt->close();
} elseif (isset($_SESSION['user_id'])) {
    $user_type = 'User';
    $user_id = $_SESSION['user_id'];
    $login_time = isset($_SESSION['user_login_time']) ? $_SESSION['user_login_time'] : $logout_time;
    // Fetch user email
    $query = "SELECT email FROM users WHERE id = ?";
    $stmt = $conn->prepare($query);
    $stmt->bind_param('i', $user_id);
    $stmt->execute();
    $result = $stmt->get_result();
    if ($result->num_rows > 0) {
        $user = $result->fetch_assoc();
        $email = $user['email'];
    }
    $stmt->close();
} else {
    $user_type = 'Unknown';
    $login_time = $logout_time;
}

// Calculate duration
$duration = $logout_time - $login_time; // Duration in seconds

// Handle edge case where duration is less than 1 second
if ($duration < 1) {
    $duration_message = "$user_type with email $email logged out after less than a second.";
} else {
    $minutes = floor($duration / 60);
    $seconds = $duration % 60;
    $duration_message = "$user_type with email $email logged out after $minutes minute(s) and $seconds second(s).";
}

// Unset all session variables
session_unset();

// Destroy the session
session_destroy();

// Close database connection
$conn->close();
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Logging Out - AWIT Shop</title>
    <style>
        body {
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #121212, #333);
            color: #ffffff;
            min-height: 100vh;
            display: flex;
            justify-content: center;
            align-items: center;
            margin: 0;
            text-align: center;
            overflow: hidden;
        }
        .logout-container {
            background: #1e1e1e;
            padding: 30px;
            border-radius: 15px;
            box-shadow: 0 6px 12px rgba(0, 0, 0, 0.25);
            border: 1px solid rgba(255, 193, 7, 0.15);
            animation: fadeIn 1s ease-in-out;
            max-width: 400px;
            width: 100%;
        }
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(-20px); }
            to { opacity: 1; transform: translateY(0); }
        }
        .logout-container h2 {
            color: #ffc107;
            margin-bottom: 15px;
            font-size: 2rem;
            text-transform: uppercase;
            letter-spacing: 2px;
            animation: textGlow 1.5s ease-in-out infinite alternate;
        }
        @keyframes textGlow {
            0% { text-shadow: 0 0 10px #ffc107, 0 0 20px #ffc107; }
            100% { text-shadow: 0 0 20px #ffd700, 0 0 40px #ffd700; }
        }
        .logout-container p {
            margin: 10px 0;
            font-size: 1rem;
        }
        .spinner {
            border: 5px solid rgba(255, 255, 255, 0.3);
            border-top: 5px solid #ffc107;
            border-radius: 50%;
            width: 40px;
            height: 40px;
            animation: spin 1s linear infinite;
            margin: 20px auto;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
        .logout-icon {
            font-size: 3rem;
            color: #ffc107;
            margin-bottom: 20px;
            animation: bounce 1s ease-in-out infinite;
        }
        @keyframes bounce {
            0%, 100% { transform: translateY(0); }
            50% { transform: translateY(-10px); }
        }
    </style>
</head>
<body>
    <div class="logout-container">
        <div class="logout-icon">
            <i class="fas fa-sign-out-alt"></i>
        </div>
        <h2>Logged Out</h2>
        <p><?php echo htmlspecialchars($duration_message); ?></p>
        <p>Redirecting to login page in 3 seconds...</p>
        <div class="spinner"></div>
    </div>

    <!-- Font Awesome for the logout icon -->
    <script src="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/js/all.min.js"></script>

    <!-- Redirect to the single login page after 3 seconds -->
    <script>
        setTimeout(function() {
            window.location.href = '<?php echo $redirect_url; ?>';
        }, 3000);
    </script>
</body>
</html>