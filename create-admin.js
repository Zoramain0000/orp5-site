require("dotenv").config();
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
(async()=>{
  const [username,email,displayName,password]=process.argv.slice(2);
  if(!username||!email||!displayName||!password||password.length<12){
    console.error('Usage: npm run admin:create -- username email "Display Name" "password-at-least-12-chars"');
    process.exit(1);
  }
  const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.NODE_ENV==="production"?{rejectUnauthorized:false}:false});
  try{
    const hash=await bcrypt.hash(password,12);
    await pool.query("INSERT INTO users(username,email,display_name,password_hash,role) VALUES($1,$2,$3,$4,'owner')",[username.toLowerCase(),email.toLowerCase(),displayName,hash]);
    console.log("Owner account created. Keep its credentials private.");
  }catch(e){console.error(e.message);process.exitCode=1;}
  finally{await pool.end();}
})();
