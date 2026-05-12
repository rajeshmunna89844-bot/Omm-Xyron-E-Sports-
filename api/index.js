const express = require('express');
const cors = require('cors');
const admin = require('firebase-admin');
const crypto = require('crypto');

// Initialize Firebase Admin (Assumes GOOGLE_APPLICATION_CREDENTIALS is set in env)
admin.initializeApp();
const db = admin.firestore();

const app = express();

// Middleware to capture raw body for Cashfree webhook signature verification
app.use(express.json({
    verify: (req, res, buf) => {
        req.rawBody = buf;
    }
}));
app.use(cors({ origin: true }));

// --- MIDDLEWARE ---
const authenticate = async (req, res, next) => {
    try {
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            return res.status(401).json({ error: 'Unauthorized: Missing or invalid token' });
        }
        const token = authHeader.split('Bearer ')[1];
        const decodedToken = await admin.auth().verifyIdToken(token);
        req.user = decodedToken;
        next();
    } catch (error) {
        res.status(401).json({ error: 'Unauthorized: Token verification failed' });
    }
};

const requireAdmin = async (req, res, next) => {
    // Uses a simple env var check or custom claims if configured
    if (process.env.ADMIN_UID && req.user.uid !== process.env.ADMIN_UID) {
        return res.status(403).json({ error: 'Forbidden: Admin access required' });
    }
    next();
};

// --- ROUTES ---

// 1. SIGNUP
app.post('/auth/signup', authenticate, async (req, res) => {
    try {
        const { username, email, referralCode } = req.body;
        const uid = req.user.uid;

        await db.runTransaction(async (t) => {
            const userRef = db.collection('users').doc(uid);
            const userDoc = await t.get(userRef);

            if (userDoc.exists) {
                throw new Error("User already exists");
            }

            const newReferralCode = uid.substring(0, 6).toUpperCase() + Math.floor(Math.random() * 1000);

            const newUser = {
                username: username || "Player",
                email: email || req.user.email,
                wallet: 0,
                totalXP: 0,
                joinedMatches: [],
                referralCode: newReferralCode,
                referredBy: referralCode || null,
                matchesPlayed: 0,
                totalKills: 0,
                dailyStreak: 0,
                isVIP: false,
                lastDailyReward: null,
                createdAt: admin.firestore.FieldValue.serverTimestamp()
            };

            t.set(userRef, newUser);
        });

        res.json({ success: true, message: "User profile created successfully" });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// 2. CREATE CASHFREE ORDER
app.post('/wallet/createOrder', authenticate, async (req, res) => {
    try {
        const { amount } = req.body;
        const uid = req.user.uid;

        if (!amount || amount < 10) {
            throw new Error("Invalid amount. Minimum is 10.");
        }

        const orderId = `ORDER_${uid}_${Date.now()}`;
        
        const txRef = db.collection('transactions').doc(orderId);
        await txRef.set({
            userId: uid,
            type: "DEPOSIT",
            amount: Number(amount),
            status: "PENDING",
            orderId: orderId,
            timestamp: admin.firestore.FieldValue.serverTimestamp()
        });

        const cfResponse = await fetch(`${process.env.CASHFREE_BASE_URL}/orders`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'x-client-id': process.env.CASHFREE_APP_ID,
                'x-client-secret': process.env.CASHFREE_SECRET_KEY,
                'x-api-version': process.env.CASHFREE_API_VERSION || '2023-08-01'
            },
            body: JSON.stringify({
                order_id: orderId,
                order_amount: amount,
                order_currency: "INR",
                customer_details: {
                    customer_id: uid,
                    customer_phone: "9999999999" 
                },
                order_meta: {
                    notify_url: `${process.env.BACKEND_DOMAIN}/webhook/cashfree`
                }
            })
        });

        const cfData = await cfResponse.json();

        if (!cfResponse.ok) {
            throw new Error(cfData.message || "Payment Gateway Error");
        }

        res.json({ 
            success: true, 
            paymentSessionId: cfData.payment_session_id,
            orderId: orderId 
        });

    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// 3. CASHFREE WEBHOOK
app.post('/webhook/cashfree', async (req, res) => {
    try {
        const signature = req.headers['x-webhook-signature'];
        const timestamp = req.headers['x-webhook-timestamp'];
        const rawBody = req.rawBody.toString('utf8');

        const expectedSignature = crypto.createHmac('sha256', process.env.CASHFREE_SECRET_KEY)
            .update(timestamp + rawBody)
            .digest('base64');

        if (signature !== expectedSignature) {
            return res.status(401).json({ error: "Invalid Signature" });
        }

        const payload = req.body;
        
        if (payload.type !== 'PAYMENT_SUCCESS_WEBHOOK' && payload.type !== 'PAYMENT_FAILED_WEBHOOK') {
            return res.status(200).send("Ignored");
        }

        const orderId = payload.data.order.order_id;
        const paymentStatus = payload.data.payment.payment_status;

        await db.runTransaction(async (t) => {
            const txRef = db.collection('transactions').doc(orderId);
            const txDoc = await t.get(txRef);

            if (!txDoc.exists) throw new Error("Transaction not found");

            const txData = txDoc.data();

            if (txData.status !== "PENDING") return;

            if (paymentStatus === 'SUCCESS') {
                const userRef = db.collection('users').doc(txData.userId);
                t.update(txRef, { status: "SUCCESS" });
                t.update(userRef, {
                    wallet: admin.firestore.FieldValue.increment(Number(txData.amount))
                });
            } else {
                t.update(txRef, { status: "FAILED" });
            }
        });

        res.status(200).send("OK");
    } catch (error) {
        console.error("Webhook Error:", error.message);
        res.status(500).json({ error: "Internal Server Error" });
    }
});

// 4. JOIN MATCH
app.post('/match/join', authenticate, async (req, res) => {
    try {
        const { matchId, gameUids } = req.body;
        const uid = req.user.uid;

        if (!matchId || !Array.isArray(gameUids) || gameUids.length === 0) {
            throw new Error("Invalid request data");
        }

        await db.runTransaction(async (t) => {
            const matchRef = db.collection('matches').doc(matchId);
            const userRef = db.collection('users').doc(uid);
            
            const matchDoc = await t.get(matchRef);
            const userDoc = await t.get(userRef);

            if (!matchDoc.exists) throw new Error("Match not found");
            if (!userDoc.exists) throw new Error("User not found");

            const matchData = matchDoc.data();
            const userData = userDoc.data();

            if (matchData.status !== "upcoming") throw new Error("Match is not open for joining");
            if (matchData.joinedCount >= matchData.maxPlayers) throw new Error("Match is full");
            if (userData.wallet < matchData.entryFee) throw new Error("Insufficient wallet balance");

            let expectedSize = 1;
            if (matchData.mode === 'Duo') expectedSize = 2;
            if (matchData.mode === 'Squad') expectedSize = 4;
            
            if (gameUids.length !== expectedSize) throw new Error(`Mode is ${matchData.mode}. Expected ${expectedSize} Game UIDs`);

            const teamRef = matchRef.collection('teams').doc(uid);
            const teamDoc = await t.get(teamRef);
            if (teamDoc.exists) throw new Error("You have already joined this match");

            const teamsQuery = await t.get(matchRef.collection('teams').where('gameUids', 'array-contains-any', gameUids));
            if (!teamsQuery.empty) throw new Error("One or more Game UIDs are already registered in this match");

            t.update(userRef, {
                wallet: admin.firestore.FieldValue.increment(-matchData.entryFee),
                joinedMatches: admin.firestore.FieldValue.arrayUnion(matchId)
            });

            t.update(matchRef, {
                joinedCount: admin.firestore.FieldValue.increment(1)
            });

            t.set(teamRef, {
                ownerUid: uid,
                ownerUsername: userData.username,
                gameUids: gameUids,
                prizeDistributed: false,
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });

            const txRef = db.collection('transactions').doc();
            t.set(txRef, {
                userId: uid,
                type: "MATCH_JOIN",
                amount: -matchData.entryFee,
                matchId: matchId,
                status: "SUCCESS",
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });
        });

        res.json({ success: true, message: "Joined match successfully" });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// 5. DAILY REWARDS
app.post('/rewards/daily', authenticate, async (req, res) => {
    try {
        const uid = req.user.uid;

        await db.runTransaction(async (t) => {
            const userRef = db.collection('users').doc(uid);
            const userDoc = await t.get(userRef);
            
            if (!userDoc.exists) throw new Error("User not found");
            const userData = userDoc.data();

            const now = new Date();
            if (userData.lastDailyReward) {
                const lastRewardTime = userData.lastDailyReward.toDate();
                const hoursSinceLast = Math.abs(now - lastRewardTime) / 36e5;
                if (hoursSinceLast < 24) {
                    throw new Error(`Reward already claimed. Try again in ${Math.ceil(24 - hoursSinceLast)} hours.`);
                }
            }

            const rewardAmount = 5; 
            const xpAmount = 10;

            t.update(userRef, {
                wallet: admin.firestore.FieldValue.increment(rewardAmount),
                totalXP: admin.firestore.FieldValue.increment(xpAmount),
                dailyStreak: admin.firestore.FieldValue.increment(1),
                lastDailyReward: admin.firestore.FieldValue.serverTimestamp()
            });

            const txRef = db.collection('transactions').doc();
            t.set(txRef, {
                userId: uid,
                type: "DAILY_REWARD",
                amount: rewardAmount,
                status: "SUCCESS",
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });
        });

        res.json({ success: true, message: "Daily reward claimed" });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// 6. WITHDRAW
app.post('/wallet/withdraw', authenticate, async (req, res) => {
    try {
        const { amount, upiId } = req.body;
        const uid = req.user.uid;

        if (!amount || amount < 50) throw new Error("Minimum withdrawal amount is 50");
        if (!upiId) throw new Error("UPI ID is required");

        await db.runTransaction(async (t) => {
            const userRef = db.collection('users').doc(uid);
            const userDoc = await t.get(userRef);

            if (!userDoc.exists) throw new Error("User not found");
            const userData = userDoc.data();

            if (userData.wallet < amount) throw new Error("Insufficient wallet balance");

            t.update(userRef, {
                wallet: admin.firestore.FieldValue.increment(-Number(amount))
            });

            const txRef = db.collection('transactions').doc();
            t.set(txRef, {
                userId: uid,
                type: "WITHDRAW",
                amount: -Number(amount),
                upiId: upiId,
                status: "PENDING",
                timestamp: admin.firestore.FieldValue.serverTimestamp()
            });
        });

        res.json({ success: true, message: "Withdrawal request submitted" });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// 7. ADMIN: DISTRIBUTE MATCH PRIZES
app.post('/admin/match/distribute', authenticate, requireAdmin, async (req, res) => {
    try {
        const { matchId, gameUid, rank, kills } = req.body;

        if (!matchId || !gameUid || typeof rank !== 'number' || typeof kills !== 'number') {
            throw new Error("Invalid parameters");
        }

        await db.runTransaction(async (t) => {
            const matchRef = db.collection('matches').doc(matchId);
            const matchDoc = await t.get(matchRef);

            if (!matchDoc.exists) throw new Error("Match not found");
            const matchData = matchDoc.data();

            const teamsQuery = await t.get(matchRef.collection('teams').where('gameUids', 'array-contains', gameUid).limit(1));
            
            if (teamsQuery.empty) throw new Error(`No team found with gameUid: ${gameUid}`);
            
            const teamDoc = teamsQuery.docs[0];
            const teamData = teamDoc.data();
            const ownerUid = teamData.ownerUid;

            if (teamData.prizeDistributed) {
                throw new Error("Prize already distributed for this team");
            }

            const rankPrize = matchData.rankPrizes ? (matchData.rankPrizes[rank] || 0) : 0;
            const killPrize = kills * (matchData.perKillRate || 0);
            const totalPrize = rankPrize + killPrize;
            const xpGained = 50 + (kills * 10); 

            const userRef = db.collection('users').doc(ownerUid);
            
            t.update(userRef, {
                wallet: admin.firestore.FieldValue.increment(totalPrize),
                totalXP: admin.firestore.FieldValue.increment(xpGained),
                totalKills: admin.firestore.FieldValue.increment(kills),
                matchesPlayed: admin.firestore.FieldValue.increment(1)
            });

            t.update(teamDoc.ref, {
                prizeDistributed: true,
                resultStatus: rank === 1 ? 'Won' : 'Completed',
                prizeWon: totalPrize,
                xpGained: xpGained,
                rankAchieved: rank,
                totalKillsAchieved: kills
            });

            if (totalPrize > 0) {
                const txRef = db.collection('transactions').doc();
                t.set(txRef, {
                    userId: ownerUid,
                    type: "MATCH_PRIZE",
                    amount: totalPrize,
                    matchId: matchId,
                    status: "SUCCESS",
                    desc: `Match Reward (Rank ${rank}, Kills ${kills})`,
                    timestamp: admin.firestore.FieldValue.serverTimestamp()
                });
            }
        });

        res.json({ success: true, message: `Distributed prize for ${gameUid}` });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
    console.log(`Esports Backend API running on port ${PORT}`);
});
