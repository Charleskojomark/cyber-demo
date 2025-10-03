# Quick Start Guide - ML-IDS Demo

Get up and running in 5 minutes! 🚀

## Step 1: Open the Application

**Option A: Direct File Access**
```
Double-click index.html in your file browser
```

**Option B: Local Server (Recommended)**
```bash
# Using Python
python -m http.server 8000

# Using Node.js
npx http-server

# Using PHP
php -S localhost:8000
```

Then open: `http://localhost:8000`

## Step 2: Create Admin Account

1. You'll see the setup screen
2. Enter username: `admin`
3. Enter password: `password123` (or your choice)
4. Confirm password
5. Click "Create Account"

## Step 3: Generate Sample Data

1. Click "Ingest Data" in navigation
2. Scroll to "Generate Synthetic Data"
3. Set:
   - Number of Records: `100`
   - Malicious Ratio: `20%`
4. Click "Generate"
5. Wait for processing to complete

## Step 4: View Results

1. Click "Dashboard" in navigation
2. You'll see:
   - ✅ Total alerts generated
   - 📊 Charts showing alert distribution
   - 📋 Recent alerts list

## Step 5: Explore Features

**View Alerts:**
- Click "Alerts" → See all detected threats
- Click any alert to view details

**Upload a Model:**
- Click "Models" → "Upload Model"
- Select `samples/sample_model_logistic.json`
- Click "Upload" → "Activate"

**Create a Rule:**
- Click "Rules" → "Add Rule"
- Name: `High Traffic Alert`
- Condition: `packet.bytes > 10000`
- Severity: `Medium`
- Click "Save Rule"

**Upload Real Data:**
- Click "Ingest Data" → "Upload File"
- Select `samples/sample_traffic.csv`
- Review column mapping
- Click "Apply & Extract Features"

## Next Steps

📖 **Read the Full Documentation:**
- `README.md` - Complete overview
- `docs/USER_GUIDE.md` - Detailed usage instructions
- `docs/TECHNICAL.md` - Architecture and API reference

🎓 **Try These Scenarios:**
1. Create custom detection rules
2. Compare different ML models
3. Export and analyze alerts
4. Test backup/restore functionality

🛠️ **Customize:**
- Adjust settings (retention, thresholds)
- Create domain-specific rules
- Upload your own ML models
- Import your own network data

## Common First-Time Issues

**Q: No alerts appearing?**
- A: Make sure rules are enabled (Rules page)
- A: Check that data was processed (Ingest Data page)

**Q: Can't login?**
- A: Password must be at least 6 characters
- A: Try resetting (Settings → Reset Application)

**Q: Charts not showing?**
- A: Refresh the page
- A: Check browser console for errors

**Q: Storage quota exceeded?**
- A: Reduce max alerts in Settings
- A: Export data and reset application

## Tips for Best Experience

✅ **DO:**
- Use Chrome, Firefox, or Edge
- Generate synthetic data for testing
- Export data before resetting
- Review default rules before creating new ones

❌ **DON'T:**
- Store sensitive production data
- Use in actual security monitoring
- Forget to logout when done
- Delete all alerts without exporting

## Quick Reference

**Default Login:**
- Username: (your choice during setup)
- Password: (your choice during setup)

**Sample Files Location:**
- `samples/sample_traffic.csv`
- `samples/sample_model_logistic.json`
- `samples/sample_model_tree.json`

**Key Shortcuts:**
- Dashboard: Overview + charts
- Alerts: Detailed alert list
- Ingest Data: Upload or generate data
- Models: ML model management
- Rules: Detection rule editor
- Settings: Configuration + backup

---

**Need Help?**
Check `README.md` or `docs/USER_GUIDE.md` for detailed instructions.

**Ready to Learn More?**
Explore the technical documentation in `docs/TECHNICAL.md`.

---

🛡️ **Happy Detecting!**
