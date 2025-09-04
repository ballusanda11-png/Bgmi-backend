// server.js
// BGMI Loader Backend - Full (Hindi comments)
// APIs: admin register/login, users, keys (generate/list/disable/validate)
// Configure via env: MONGO_URL, JWT_SECRET, PORT
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcrypt");
const crypto = require("crypto");

const app = express();
app.use(cors());
app.use(express.json());

// Default config - production me ENV variables set karein
const MONGO_URL = process.env.MONGO_URL || "mongodb+srv://<username>:<password>@cluster0.mongodb.net/bgmi_loader";
const JWT_SECRET = process.env.JWT_SECRET || "change_this_jwt_secret_in_prod";

mongoose.connect(MONGO_URL)
  .then(() => console.log("✅ MongoDB connected"))
  .catch(err => console.error("❌ MongoDB error:", err.message));

// Models
const Admin = require("./models/Admin");
const User = require("./models/User");
const Key = require("./models/Key");

// Middleware: admin auth
const auth = (req, res, next) => {
  const token = req.headers["authorization"];
  if (!token) return res.status(401).json({ message: "Token missing" });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.adminId = decoded.id;
    next();
  } catch (e) {
    return res.status(401).json({ message: "Invalid or expired token" });
  }
};

// ---------------- Admin -----------------
// Register - ek baar use karke remove/disable kar dein production me
app.post("/admin/register", async (req, res) => {
  try {
    const { username, password } = req.body;
    if (!username || !password) return res.status(400).json({ message: "Username/Password required" });
    const exists = await Admin.findOne({ username });
    if (exists) return res.status(409).json({ message: "Admin already exists" });
    const hashed = await bcrypt.hash(password, 10);
    const admin = new Admin({ username, password: hashed });
    await admin.save();
    res.json({ message: "Admin created" });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// Login
app.post("/admin/login", async (req, res) => {
  try {
    const { username, password } = req.body;
    const admin = await Admin.findOne({ username });
    if (!admin) return res.status(404).json({ message: "Admin not found" });
    const valid = await bcrypt.compare(password, admin.password);
    if (!valid) return res.status(401).json({ message: "Invalid password" });
    const token = jwt.sign({ id: admin._id }, JWT_SECRET, { expiresIn: "6h" });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// ---------------- Users -----------------
app.get("/users", auth, async (req, res) => {
  const users = await User.find().sort({ createdAt: -1 });
  res.json(users);
});
app.post("/users", auth, async (req, res) => {
  const { username, email } = req.body;
  if (!username || !email) return res.status(400).json({ message: "username & email required" });
  const user = new User({ username, email });
  await user.save();
  res.json(user);
});

// ---------------- Keys -----------------
function generateKeyString() {
  return "KEY-" + crypto.randomBytes(8).toString("hex").slice(0,12).toUpperCase();
}

// Generate new key
app.post("/keys/generate", auth, async (req, res) => {
  try {
    const { expiryDays, note } = req.body;
    const keyString = generateKeyString();
    let expiry = null;
    if (expiryDays && Number(expiryDays) > 0) {
      expiry = new Date(Date.now() + Number(expiryDays) * 24*60*60*1000);
    }
    const key = new Key({ key: keyString, status: "active", expiry, createdBy: req.adminId, note });
    await key.save();
    res.json({ message: "Key generated", key });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// List keys
app.get("/keys", auth, async (req, res) => {
  const keys = await Key.find().sort({ createdAt: -1 });
  res.json(keys);
});

// Disable key
app.put("/keys/disable/:id", auth, async (req, res) => {
  const key = await Key.findByIdAndUpdate(req.params.id, { status: "disabled" }, { new: true });
  res.json(key);
});

// Validate key (public, used by loader)
app.post("/keys/validate", async (req, res) => {
  try {
    const { key } = req.body;
    if (!key) return res.status(400).json({ message: "Key required" });
    const found = await Key.findOne({ key });
    if (!found) return res.status(401).json({ message: "Invalid key" });
    if (found.status !== "active") return res.status(403).json({ message: "Key not active" });
    if (found.expiry && new Date(found.expiry) < new Date()) return res.status(403).json({ message: "Key expired" });
    found.lastUsed = new Date();
    await found.save();
    res.json({ message: "Key valid", allowed: true });
  } catch (err) {
    res.status(500).json({ message: "Server error" });
  }
});

// Health
app.get("/", (req, res) => res.send("BGMI Loader Backend (Full) ✅"));

const PORT = process.env.PORT || 5001;
app.listen(PORT, () => console.log(`🚀 Server running on port ${PORT}`));
