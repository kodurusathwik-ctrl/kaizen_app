const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");
const pool = require("./db");

const app = express();
const PORT = 5500;
const SECRET = "kaizen_secret";

app.use(cors());
app.use(express.json());
app.use(express.static("public"));

app.get("/", (req, res) => {
  res.send("Kaizen Backend is Running");
});

app.get("/test-db", async (req, res) => {
  try {
    const result = await pool.query("SELECT NOW()");
    res.json({ success: true, time: result.rows[0] });
  } catch (error) {
    console.error("DB test error:", error.message);
    res.status(500).json({ success: false, error: error.message });
  }
});

function auth(req, res, next) {
  try {
    const token = req.headers.authorization;

    if (!token) {
      return res.status(401).json({ message: "No token provided." });
    }

    const decoded = jwt.verify(token, SECRET);
    req.user = decoded;
    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid token." });
  }
}

app.post("/signup", async (req, res) => {
  try {
    const { name, email, password } = req.body;

    if (!name || !email || !password) {
      return res.status(400).json({ message: "Name, email and password are required." });
    }

    const existingUser = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email]
    );

    if (existingUser.rows.length > 0) {
      return res.status(400).json({ message: "User already exists." });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const result = await pool.query(
      "INSERT INTO users (name, email, password) VALUES ($1, $2, $3) RETURNING id, name, email",
      [name, email, hashedPassword]
    );

    res.status(201).json({
      message: "Signup successful",
      user: result.rows[0]
    });
  } catch (error) {
    console.error("Signup error:", error.message);
    res.status(500).json({ message: "Server error during signup." });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required." });
    }

    const result = await pool.query(
      "SELECT * FROM users WHERE email = $1",
      [email]
    );

    if (result.rows.length === 0) {
      return res.status(400).json({ message: "User not found." });
    }

    const user = result.rows[0];
    const isMatch = await bcrypt.compare(password, user.password);

    if (!isMatch) {
      return res.status(400).json({ message: "Invalid password." });
    }

    const token = jwt.sign(
      { id: user.id, email: user.email },
      SECRET,
      { expiresIn: "1d" }
    );

    res.json({
      message: "Login successful",
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email
      }
    });
  } catch (error) {
    console.error("Login error:", error.message);
    res.status(500).json({ message: "Server error during login." });
  }
});

app.post("/projects", auth, async (req, res) => {
  try {
    const { title, description } = req.body;

    if (!title || !description) {
      return res.status(400).json({ message: "Title and description are required." });
    }

    const result = await pool.query(
      "INSERT INTO projects (user_id, title, description) VALUES ($1, $2, $3) RETURNING *",
      [req.user.id, title, description]
    );

    res.status(201).json({
      message: "Project created successfully",
      project: result.rows[0]
    });
  } catch (error) {
    console.error("Create project error:", error.message);
    res.status(500).json({ message: "Server error while creating project." });
  }
});

app.get("/projects", auth, async (req, res) => {
  try {
    const result = await pool.query(
      "SELECT * FROM projects WHERE user_id = $1 ORDER BY created_at DESC",
      [req.user.id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error("Get projects error:", error.message);
    res.status(500).json({ message: "Server error while fetching projects." });
  }
});

app.post("/timetable", auth, async (req, res) => {
  try {
    const { project_id, task, start_time, end_time, date } = req.body;

    if (!project_id || !task || !start_time || !end_time || !date) {
      return res.status(400).json({
        message: "Project ID, task, start time, end time, and date are required."
      });
    }

    const projectCheck = await pool.query(
      "SELECT * FROM projects WHERE id = $1 AND user_id = $2",
      [project_id, req.user.id]
    );

    if (projectCheck.rows.length === 0) {
      return res.status(403).json({ message: "Project not found or access denied." });
    }

    const result = await pool.query(
      "INSERT INTO timetable (project_id, task, start_time, end_time, date) VALUES ($1, $2, $3, $4, $5) RETURNING *",
      [project_id, task, start_time, end_time, date]
    );

    res.status(201).json({
      message: "Timetable entry added successfully",
      timetable: result.rows[0]
    });
  } catch (error) {
    console.error("Add timetable error:", error.message);
    res.status(500).json({ message: "Server error while adding timetable." });
  }
});

app.get("/timetable/:project_id", auth, async (req, res) => {
  try {
    const { project_id } = req.params;

    const projectCheck = await pool.query(
      "SELECT * FROM projects WHERE id = $1 AND user_id = $2",
      [project_id, req.user.id]
    );

    if (projectCheck.rows.length === 0) {
      return res.status(403).json({ message: "Project not found or access denied." });
    }

    const result = await pool.query(
      "SELECT * FROM timetable WHERE project_id = $1 ORDER BY date ASC, start_time ASC",
      [project_id]
    );

    res.json(result.rows);
  } catch (error) {
    console.error("Get timetable error:", error.message);
    res.status(500).json({ message: "Server error while fetching timetable." });
  }
});

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});