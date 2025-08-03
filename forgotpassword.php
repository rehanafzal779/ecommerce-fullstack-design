<?php
session_start();

// Debugging: Check if the file exists
if (!file_exists('includes/config.php')) {
    die("Error: Database connection file not found at 'includes/config.php'. Please verify the file path.");
}

include 'includes/config.php'; // Corrected path

// Handle form submission
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = filter_var($_POST['email'], FILTER_SANITIZE_EMAIL);

    // Check if email exists in users, sellers, or admins table
    $user_type = null;
    $query = "SELECT id FROM users WHERE email = ?";
    $stmt = $conn->prepare($query);
    if (!$stmt) {
        die("Error preparing statement: " . $conn->error);
    }
    $stmt->bind_param('s', $email);
    $stmt->execute();
    $result = $stmt->get_result();
    if ($result->num_rows > 0) {
        $user_type = 'user';
    }

    if (!$user_type) {
        $query = "SELECT id FROM sellers WHERE email = ?";
        $stmt = $conn->prepare($query);
        if (!$stmt) {
            die("Error preparing statement: " . $conn->error);
        }
        $stmt->bind_param('s', $email);
        $stmt->execute();
        $result = $stmt->get_result();
        if ($result->num_rows > 0) {
            $user_type = 'seller';
        }
    }

    if (!$user_type) {
        $query = "SELECT id FROM admins WHERE email = ?";
        $stmt = $conn->prepare($query);
        if (!$stmt) {
            die("Error preparing statement: " . $conn->error);
        }
        $stmt->bind_param('s', $email);
        $stmt->execute();
        $result = $stmt->get_result();
        if ($result->num_rows > 0) {
            $user_type = 'admin';
        }
    }

    if ($user_type) {
        // Generate a reset token
        $token = bin2hex(random_bytes(32));
        $expires_at = date('Y-m-d H:i:s', strtotime('+1 hour')); // Token expires in 1 hour

        // Store the token in the password_resets table
        $query = "INSERT INTO password_resets (email, token, user_type, expires_at) VALUES (?, ?, ?, ?)";
        $stmt = $conn->prepare($query);
        if (!$stmt) {
            die("Error preparing statement: " . $conn->error);
        }
        $stmt->bind_param('ssss', $email, $token, $user_type, $expires_at);
        $stmt->execute();

        // Display success message and redirect
        $success = "Email verified in the database. Redirecting to reset password page...";
        header("Refresh: 3; url=resetpassword.php?token=$token&email=$email");
    } else {
        $error = "No account found with that email.";
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Forgot Password | AWIT Shop</title>
    <style>
        /* Global Styles */
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Poppins', sans-serif;
        }

        /* Body Styling */
        body {
            background: linear-gradient(135deg, #222, #444);
            color: white;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            padding: 20px;
            animation: fadeIn 2s ease-in-out;
        }

        /* Animations */
        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(-20px); }
            to { opacity: 1; transform: translateY(0); }
        }

        @keyframes textGlow {
            0% { text-shadow: 0 0 10px #ffdd57, 0 0 20px #ffdd57, 0 0 30px #ffdd57; }
            100% { text-shadow: 0 0 20px #ffd700, 0 0 40px #ffd700, 0 0 60px #ffd700; }
        }

        /* Page Wrapper */
        .forgot-password-wrapper {
            display: flex;
            justify-content: center;
            align-items: center;
            flex-direction: column;
            width: 100%;
        }

        /* Logo Section */
        .logo-container {
            display: flex;
            align-items: center;
            justify-content: center;
            margin-bottom: 20px;
            animation: fadeIn 1.5s ease-in-out;
        }

        .logo-text {
            font-size: 50px;
            font-weight: bold;
            color: #ffdd57;
            text-transform: uppercase;
            letter-spacing: 3px;
            text-align: center;
            animation: textGlow 1.5s ease-in-out infinite alternate;
        }

        /* Form Container */
        .container {
            background: #333;
            padding: 30px;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.2);
            width: 100%;
            max-width: 450px;
            animation: fadeIn 1s ease-in-out;
        }

        /* Heading */
        .container h2 {
            text-align: center;
            font-size: 30px;
            font-weight: bold;
            color: #ffdd57;
            text-transform: uppercase;
            letter-spacing: 3px;
            animation: textGlow 1.5s ease-in-out infinite alternate;
        }

        /* Messages */
        .error {
            color: #ff4444;
            font-size: 14px;
            text-align: center;
            margin-top: 10px;
        }

        .success {
            color: #ffdd57;
            font-size: 14px;
            text-align: center;
            margin-top: 10px;
        }

        /* Input Fields */
        label {
            font-weight: bold;
            color: white;
            display: block;
            margin-top: 10px;
        }

        input {
            width: 100%;
            padding: 12px;
            margin-top: 5px;
            border: none;
            border-radius: 5px;
            outline: none;
            background: #444;
            color: white;
            transition: 0.3s;
        }

        input:focus {
            box-shadow: 0 0 10px rgba(255, 221, 87, 0.5);
        }

        /* Submit Button */
        button {
            width: 100%;
            padding: 14px;
            border: none;
            border-radius: 8px;
            background: #ffdd57;
            color: #222;
            font-size: 1rem;
            font-weight: bold;
            cursor: pointer;
            transition: 0.3s;
            margin-top: 15px;
        }

        button:hover {
            background: #ffd700;
            transform: scale(1.05);
            box-shadow: 0 0 20px #ffd700;
        }

        /* Footer Links */
        .card-footer {
            text-align: center;
            margin-top: 20px;
        }

        .card-footer button {
            background: transparent;
            border: 1px solid #ffdd57;
            color: #ffdd57;
            padding: 10px 20px;
            border-radius: 5px;
            cursor: pointer;
            transition: 0.3s;
        }

        .card-footer button:hover {
            background: #ffdd57;
            color: #222;
            transform: scale(1.05);
        }

        /* Responsive Design */
        @media (max-width: 768px) {
            .logo-text {
                font-size: 40px;
                letter-spacing: 2px;
            }

            .container {
                padding: 25px;
                max-width: 90%;
            }

            input {
                padding: 10px;
            }

            button {
                padding: 12px;
            }
        }

        @media (max-width: 480px) {
            .logo-text {
                font-size: 30px;
            }

            .container {
                padding: 20px;
            }

            input {
                padding: 10px;
            }

            button {
                padding: 10px;
            }
        }
    </style>
</head>
<body>
    <div class="forgot-password-wrapper">
        <div class="logo-container">
            <div class="logo-text">
                <span>AWIT</span> Shop
            </div>
        </div>

        <div class="container">
            <h2>Forgot Password</h2>
            <?php if (isset($error)) { ?>
                <p class="error"><?php echo $error; ?></p>
            <?php } ?>
            <?php if (isset($success)) { ?>
                <p class="success"><?php echo $success; ?></p>
            <?php } else { ?>
                <form method="POST" action="">
                    <label for="email">Enter your email</label>
                    <input type="email" id="email" name="email" placeholder="Enter your email" required>
                    <button type="submit">Send Reset Link</button>
                </form>
            <?php } ?>

            <div class="card-footer">
                <button onclick="window.location.href='login.php'">Back to Login</button>
            </div>
        </div>
    </div>
</body>
</html>