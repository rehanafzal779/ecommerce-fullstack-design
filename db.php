<?php
// Database connection details
$servername = "localhost";
$username = "root";
$password = "";
$database = "ecommerce"; // Update with your actual DB name

// Create connection
$conn = new mysqli($servername, $username, $password, $database);

// Check connection
if ($conn->connect_error) {
    die("Connection failed: " . $conn->connect_error);
}

// Optional: Enable detailed error reporting (for debugging purposes)
$conn->set_charset("utf8"); // To handle special characters in the database

?>
