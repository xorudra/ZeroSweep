import { Global, Module } from "@nestjs/common";
import { prisma } from "@zerosweep/database";
import { IntelDatabaseService } from "./intel-database.service";
import { PRISMA } from "./prisma.tokens";

export { PRISMA };
export type PrismaClientLike = typeof prisma;

@Global()
@Module({
  providers: [{ provide: PRISMA, useValue: prisma }, IntelDatabaseService],
  exports: [PRISMA, IntelDatabaseService],
})
export class PrismaModule {}
