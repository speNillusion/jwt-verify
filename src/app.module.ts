import { Module } from '@nestjs/common';
import { UserModule } from './users/user.module';
import { PwdGenModule } from './pwdGen/pwd.module';
import { ConfigModule } from '@nestjs/config';
import { CoreModule } from './core/core.module';
import { AppController } from './app.controller';
import { DbMain } from './database/db.main';
import { UserToken } from './users/login/token/user.token';

@Module({
  imports: [
    ConfigModule.forRoot(
      {
        isGlobal: true
      }
    ),
    CoreModule,
    UserModule,
    PwdGenModule
  ],
  controllers: [
    AppController
  ],
  providers: [
    DbMain,
    UserToken
  ]
})
export class AppModule { }
