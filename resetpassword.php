<?php
session_start();

// Debugging: Check if the file exists
if (!file_exists('includes/config.php')) {
    die("Error: Database connection file not found at 'includes/config.php'. Please verify the file path.");
}

include 'includes/config.php';

// Check if token and email are provided
if (!isset($_GET['token']) || !isset($_GET['email'])) {
    header("Location: forgotpassword.php");
    exit();
}

$token = $_GET['token'];
$email = filter_var($_GET['email'], FILTER_SANITIZE_EMAIL);

// Verify the token
$query = "SELECT user_type, expires_at FROM password_resets WHERE email = ? AND token = ? ORDER BY created_at DESC LIMIT 1";
$stmt = $conn->prepare($query);
if (!$stmt) {
    die("Error preparing statement: " . $conn->error);
}
$stmt->bind_param('ss', $email, $token);
$stmt->execute();
$result = $stmt->get_result();

if ($result->num_rows === 0) {
    $error = "Invalid or expired token.";
} else {
    $row = $result->fetch_assoc();
    $user_type = $row['user_type'];
    $expires_at = strtotime($row['expires_at']);
    $current_time = strtotime(date('Y-m-d H:i:s'));

    if ($current_time > $expires_at) {
        $error = "Token has expired.";
    }
}

// Handle password reset
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($error)) {
    $new_password = $_POST['new-password'];
    $confirm_password = $_POST['confirm-password'];

    // Validate password
    if (!preg_match('/^(?=.*[a-z])(?=.*[A-Z]).{6,}$/', $new_password)) {
        $error = "Password must be at least 6 characters and include both uppercase and lowercase letters!";
    } elseif ($new_password !== $confirm_password) {
        $error = "Passwords do not match!";
    } else {
        // Hash the new password
        $hashed_password = password_hash($new_password, PASSWORD_DEFAULT);

        // Update the password in the appropriate table
        $table = $user_type === 'user' ? 'users' : ($user_type === 'seller' ? 'sellers' : 'admins');
        $query = "UPDATE $table SET password = ? WHERE email = ?";
        $stmt = $conn->prepare($query);
        if (!$stmt) {
            die("Error preparing statement: " . $conn->error);
        }
        $stmt->bind_param('ss', $hashed_password, $email);
        $stmt->execute();

        // Check if the update was successful
        if ($stmt->affected_rows > 0) {
            // Delete the token
            $query = "DELETE FROM password_resets WHERE email = ? AND token = ?";
            $stmt = $conn->prepare($query);
            if (!$stmt) {
                die("Error preparing statement: " . $conn->error);
            }
            $stmt->bind_param('ss', $email, $token);
            $stmt->execute();

            $success = true;
        } else {
            $error = "Failed to update password. Please try again.";
        }
    }
}
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reset Password | AWIT Shop</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Poppins', sans-serif;
        }

        body {
            background: linear-gradient(135deg, #222, #444);
            color: white;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            position: relative;
            animation: fadeIn 2s ease-in-out;
        }

        .reset-password-wrapper {
            display: flex;
            justify-content: center;
            align-items: center;
            width: 100%;
            flex-wrap: wrap;
        }

        .logo-container {
            display: flex;
            align-items: center;
            justify-content: center;
            margin-right: 50px;
            animation: fadeIn 1.5s ease-in-out;
        }

        .logo-text {
            font-size: 60px;
            font-weight: bold;
            color: #ffdd57;
            margin-left: 15px;
            text-transform: uppercase;
            letter-spacing: 3px;
            position: relative;
            animation: textGlow 1.5s ease-in-out infinite alternate;
        }

        @keyframes fadeIn {
            from { opacity: 0; transform: translateY(-20px); }
            to { opacity: 1; transform: translateY(0); }
        }

        @keyframes textGlow {
            0% { text-shadow: 0 0 10px #ffdd57, 0 0 20px #ffdd57; }
            100% { text-shadow: 0 0 20px #ffd700, 0 0 40px #ffd700; }
        }

        .container {
            background: #333;
            padding: 30px;
            border-radius: 15px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.2);
            width: 100%;
            max-width: 450px;
            animation: fadeIn 1s ease-in-out;
        }

        .container h2 {
            text-align: center;
            color: #ffdd57;
            margin-bottom: 20px;
            text-transform: uppercase;
            letter-spacing: 3px;
            animation: textGlow 1.5s ease-in-out infinite alternate;
        }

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

        .error {
            color: #ff4444;
            font-size: 14px;
            margin-top: 5px;
            text-align: center;
            display: none;
        }

        .error.visible {
            display: block;
        }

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

        #successMessage {
            text-align: center;
            color: #ffdd57;
            display: none;
        }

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

            .logo-container {
                margin-right: 0;
                margin-bottom: 20px;
            }

            .reset-password-wrapper {
                flex-direction: column;
            }
        }
    </style>
</head>
<body>
    <div class="reset-password-wrapper">
        <div class="logo-container">
            <div class="logo-text">
                <span>AWIT</span> Shop
            </div>
        </div>

        <div class="container">
            <h2>Reset Password</h2>
            <?php if (isset($error)) { ?>
                <p class="error visible"><?php echo $error; ?></p>
            <?php } elseif (isset($success)) { ?>
                <div id="successMessage" style="display: block;">
                    <h3>Password Reset Successfully!</h3>
                    <p>You will be redirected to the login page shortly.</p>
                </div>
            <?php } else { ?>
                <form id="resetPasswordForm" method="POST" action="">
                    <label for="new-password">Enter New Password</label>
                    <input type="password" id="new-password" name="new-password" placeholder="Enter new password" required>

                    <label for="confirm-password">Confirm New Password</label>
                    <input type="password" id="confirm-password" name="confirm-password" placeholder="Confirm new password" required>

                    <p id="errorMessage" class="error"></p>

                    <button type="submit">Reset Password</button>
                </form>
            <?php } ?>

            <div class="card-footer">
                <button onclick="window.location.href='login.php'">Back to Login Page</button>
            </div>
        </div>
    </div>

    <script>
        <?php if (isset($success)) { ?>
            setTimeout(function() {
                window.location.href = 'login.php';
            }, 5000);
        <?php } ?>

        document.getElementById('resetPasswordForm')?.addEventListener('submit', function(event) {
            event.preventDefault();

            const password = document.getElementById("new-password").value;
            const confirmPassword = document.getElementById("confirm-password").value;
            const errorMessage = document.getElementById("errorMessage");

            // Password must be at least 6 characters long and contain both uppercase and lowercase letters
            const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z]).{6,}$/;

            if (!passwordRegex.test(password)) {
                errorMessage.innerText = "Password must be at least 6 characters and include both uppercase and lowercase letters!";
                errorMessage.classList.add('visible');
                return;
            }

            if (password !== confirmPassword) {
                errorMessage.innerText = "Passwords do not match!";
                errorMessage.classList.add('visible');
                return;
            }

            // If validation passes, submit the form
            this.submit();
        });
    </script>
</body>
</html>