import express from "express";
import mongoose from "mongoose";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import multer from "multer";
import cors from "cors";
import dotenv from "dotenv";
import path from "path";
import fs from "fs";

dotenv.config();
const app = express();
app.use(cors());
app.use(express.json());
app.use("/uploads", express.static("uploads")); // serve profile photos

// MongoDB connection
mongoose.connect(process.env.MONGO_URI || "mongodb://localhost:27017/careerportal", {
    useNewUrlParser: true,
    useUnifiedTopology: true,
});

// User Schema
const userSchema = new mongoose.Schema({
    firstName: String,
    middleName: String,
    lastName: String,
    email: { type: String, unique: true },
    mobile: String,
    password: String,
    profilePhoto: { type: String, default: "" },
});

const User = mongoose.model("User", userSchema);

// Multer setup for photo upload
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        const dir = "./uploads/";
        if (!fs.existsSync(dir)) fs.mkdirSync(dir);
        cb(null, dir);
    },
    filename: (req, file, cb) => {
        cb(null, Date.now() + path.extname(file.originalname));
    },
});
const upload = multer({ storage });

// Signup route
app.post("/signup", async (req, res) => {
    try {
        const { firstName, middleName, lastName, email, mobile, password } = req.body;
        const hashed = await bcrypt.hash(password, 10);
        const user = new User({ firstName, middleName, lastName, email, mobile, password: hashed });
        await user.save();
        res.json({ message: "User registered successfully!" });
    } catch (err) {
        res.status(400).json({ error: "Email already exists or invalid data." });
    }
});

// Signin route
app.post("/signin", async (req, res) => {
    const { email, password } = req.body;
    const user = await User.findOne({ email });
    if (!user) return res.status(400).json({ error: "Invalid credentials" });

    const valid = await bcrypt.compare(password, user.password);
    if (!valid) return res.status(400).json({ error: "Invalid credentials" });

    const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET || "secret", { expiresIn: "2h" });
    res.json({ token, user });
});

// Middleware to verify JWT
function verifyToken(req, res, next) {
    const token = req.headers.authorization?.split(" ")[1];
    if (!token) return res.status(401).json({ error: "Unauthorized" });

    jwt.verify(token, process.env.JWT_SECRET || "secret", (err, decoded) => {
        if (err) return res.status(403).json({ error: "Invalid token" });
        req.userId = decoded.id;
        next();
    });
}

// Get user profile
app.get("/profile", verifyToken, async (req, res) => {
    const user = await User.findById(req.userId).select("-password");
    res.json(user);
});

// Update profile photo
app.post("/profile/photo", verifyToken, upload.single("photo"), async (req, res) => {
    const user = await User.findById(req.userId);
    user.profilePhoto = /uploads/${ req.file.filename };
    await user.save();
    res.json({ message: "Photo updated", photo: user.profilePhoto });
});

app.listen(5000, () => console.log("Server running on port 5000"));