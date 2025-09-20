import * as mysql from 'mysql2';
import * as dotenv from 'dotenv';
import { DbCreate } from './db.create';

/* load env */
dotenv.config();

export const dbConnection = mysql.createConnection({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT),
  user: process.env.DB_USERNAME,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});


dbConnection.connect(async (err: any) => {

  if (err && err.message.includes('Unknown database')) {
    console.error(`Database não criada\nCriando Database ${process.env.DB_NAME}`);
    const createDb = new DbCreate();
    await createDb.createDb();
  } else if (err) {
    console.error('Erro ao conectar ao banco de dados MySQL:', err.message);
    return;
  }

  if (!err) {
    console.log('Conectado ao banco de dados MySQL');
    const createTables = new DbCreate();
    await createTables.createTable();
  }
});