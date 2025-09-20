import { dbConnection } from './db.connect';
import * as dotenv from 'dotenv';
/* load env */
dotenv.config();

export class DbCreate {
  public async createDb(): Promise<void> {
    try {

      dbConnection.query(
        `CREATE DATABASE IF NOT EXISTS ${process.env.DB_NAME}`,
        (err, results) => {
          if (err) {
            console.error('Erro ao criar banco de dados:', err.message);
          } else {
            console.log(`Banco de dados "${process.env.DB_NAME}" criado ou já existe.`);
            return results;
          }
        }
      );
    } catch (err) {
      console.error('Erro ao criar banco de dados:', err);
    }
  }

  public async createTable(): Promise<void> {
    try {

      dbConnection.query(
        `CREATE TABLE IF NOT EXISTS users (
          id INT AUTO_INCREMENT PRIMARY KEY, 
          name VARCHAR(255) NOT NULL, 
          email VARCHAR(255) UNIQUE NOT NULL, 
          pass VARCHAR(255) NOT NULL CHECK(LENGTH(pass) >= 6),
          created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
          token_key VARCHAR(255) NOT NULL
        )`,

        (err, results) => {
          if (err) {
            console.error('Erro ao criar tabela:', err.message);
          } else {
            console.log('Tabela "users" criada ou já existe.');
            return results;
          }
        }
      );
    } catch (err) {
      console.error('Erro ao criar banco de dados:', err);
    }
  }
}
