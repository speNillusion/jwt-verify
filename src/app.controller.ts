/**
 * Main application controller that handles core routes for user management and password generation.
 * This controller provides endpoints for user registration, authentication, and secure password generation.
 */
import { Controller, Body, Post, HttpCode, HttpStatus, Get, Headers, Query, Res, UseFilters, UseGuards } from "@nestjs/common";
import { Response } from 'express';
import { UserService } from "./core/services/user.service";
import { RegisterDto } from './users/DTO/dto.register';
import { ILoginResponse, IUserResponse } from './core/interfaces/user.interface';
import { HttpExceptionFilter } from './core/filters/http-exception.filter';
import { RateLimitGuard } from './core/guards/rate-limit.guard';
import { DbMain } from './database/db.main';
import { UserToken } from './users/login/token/user.token';
import { Cripto } from './users/DTO/dto.cripto';

/**
 * Main application controller that handles HTTP requests for user management and password generation.
 * Provides endpoints for user registration, authentication, and secure password generation.
 */
@Controller()
export class AppController {
    /** Maximum allowed length for generated passwords */
    private static readonly MAX_PASSWORD_LENGTH = 1000000;
    /** Default length for generated passwords when no length is specified */
    private static readonly DEFAULT_PASSWORD_LENGTH = 64;
    /** Character set used for password generation, including uppercase, lowercase, numbers and special characters */
    private static readonly ALLOWED_CHARACTERS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()_+-=[]{}|;:,.<>?/';
    /** Email address with administrative privileges */
    private readonly ADMIN_EMAIL = 'admin@admin.com';

    /**
     * Creates an instance of AppController.
     * @param userService - Service for user management operations
     * @param dbMain - Database access service
     * @param userToken - Service for token validation
     */
    constructor(
        private readonly userService: UserService,
        private readonly dbMain: DbMain,
        private readonly userToken: UserToken
    ) { }

    /**
     * Handles user registration requests.
     * Creates a new user account with the provided credentials.
     * 
     * @param body - Data transfer object containing user registration information
     * @returns Promise resolving to a standardized user response object
     */
    @Post('register')
    @HttpCode(HttpStatus.CREATED)
    async createUser(@Body() body: RegisterDto): Promise<IUserResponse> {
        const { name, email, pass } = body;
        return await this.userService.createUser({ name, email, pass });
    }

    /**
     * Handles GET requests to the register endpoint.
     * This method is implemented to explicitly reject GET requests to the registration endpoint.
     * 
     * @returns Promise resolving to an error response indicating method not allowed
     */
    @Get('register')
    @HttpCode(HttpStatus.METHOD_NOT_ALLOWED)
    async getRegister(): Promise<IUserResponse> {
        return {
            statusCode: HttpStatus.METHOD_NOT_ALLOWED,
            message: 'GET method is not supported for this endpoint'
        };
    }

    /**
     * Handles user authentication requests.
     * Authenticates a user based on credentials provided in the Authorization header.
     * Uses rate limiting to prevent brute force attacks and custom exception handling.
     * 
     * @param authHeader - Authorization header containing Base64 encoded credentials
     * @returns Promise resolving to a login response with authentication tokens
     */
    @Get('login')
    @HttpCode(HttpStatus.OK)
    @UseFilters(HttpExceptionFilter)
    @UseGuards(RateLimitGuard)
    async login(@Headers('authorization') authHeader: string): Promise<ILoginResponse> {
        const { email, password } = this.extractCredentials(authHeader);
        return await this.userService.loginUser(email, password);
    }

    /**
     * Handles POST requests to the login endpoint.
     * This method is implemented to explicitly reject POST requests to the login endpoint,
     * as authentication should be performed using GET with Authorization header.
     * 
     * @returns Promise resolving to an error response indicating method not allowed
     */
    @Post('login')
    @HttpCode(HttpStatus.METHOD_NOT_ALLOWED)
    async notUsePostLogin(): Promise<IUserResponse> {
        return {
            statusCode: HttpStatus.METHOD_NOT_ALLOWED,
            message: 'POST method is not allowed for this route'
        };
    }

    /**
     * Generates a secure random password with configurable length.
     * Requires valid authentication token and user email for verification.
     * 
     * @param res - Express response object for sending the HTTP response
     * @param authHeader - Authorization header containing the JWT token
     * @param email - Email of the authenticated user requesting password generation
     * @param length - Optional parameter specifying the desired password length
     * @returns Promise resolving to a response containing the generated password
     */
    @Post('generate')
    @HttpCode(HttpStatus.OK)
    async generateSecurePassword(
        @Res() res: Response,
        @Headers('authorization') authHeader: string,
        @Body('email') email: string,
        @Query('quant') length?: number,
    ): Promise<Response> {
        try {
            await this.validateRequest(authHeader, email, length);

            const password = await this.generatePassword(
                length || AppController.DEFAULT_PASSWORD_LENGTH,
            );

            return res.status(HttpStatus.OK).json({
                statusCode: HttpStatus.OK,
                passwordGenerated: password,
            });
        } catch (error) {
            return this.handleError(res, error);
        }
    }

    /**
     * Handles GET requests to the password generation endpoint.
     * This method is implemented to explicitly reject GET requests to the password generation endpoint,
     * as password generation should be performed using POST with proper authentication.
     * 
     * @returns Promise resolving to an error response indicating method not allowed
     */
    @Get('generate')
    @HttpCode(HttpStatus.METHOD_NOT_ALLOWED)
    async handleGetGenerateRequest(): Promise<object> {
        return {
            statusCode: HttpStatus.METHOD_NOT_ALLOWED,
            response: [
                'Method not allowed',
                'GET method is not supported for this route',
            ],
        };
    }

    /**
     * Administrative endpoint to retrieve all users in the system.
     * Restricted to users with administrative privileges.
     * Requires valid authentication token and admin email verification.
     * 
     * @param res - Express response object for sending the HTTP response
     * @param authHeader - Authorization header containing the JWT token
     * @param email - Email of the administrator requesting user data
     * @returns Promise resolving to a response containing the list of users
     */
    @Post('admin')
    @HttpCode(HttpStatus.OK)
    async getUsers(
        @Res() res: Response,
        @Headers('authorization') authHeader: string,
        @Body('email') email: string
    ): Promise<Response> {
        try {
            await this.validateAdminRequest(authHeader, email);
            const users = await this.dbMain.getDb();

            return res.status(HttpStatus.OK).json({ users });
        } catch (error) {
            return this.handleError(res, error);
        }
    }

    /**
     * Helper Methods
     */

    /**
     * Extracts email and password from the Authorization header.
     * Expects a Bearer token containing Base64 encoded credentials in the format 'email:password'.
     * 
     * @param authHeader - Authorization header from the HTTP request
     * @returns Object containing extracted email and password
     * @throws Error if the header format is invalid or credentials cannot be extracted
     */
    private extractCredentials(authHeader: string): { email: string; password: string } {
        if (!authHeader || !authHeader.startsWith('Bearer ')) {
            throw {
                status: HttpStatus.UNAUTHORIZED,
                message: 'Invalid authorization header'
            };
        }

        const base64Credentials = authHeader.split(' ')[1];
        const credentials = Buffer.from(base64Credentials, 'base64').toString('utf-8');
        const [email, password] = credentials.split(':');

        if (!email || !password) {
            throw {
                status: HttpStatus.UNAUTHORIZED,
                message: 'Invalid credentials format'
            };
        }

        return { email, password };
    }

    /**
     * Generates a secure random password with the specified length.
     * Uses a predefined set of characters including uppercase, lowercase, numbers, and special characters.
     * 
     * @param length - The desired length of the password (defaults to DEFAULT_PASSWORD_LENGTH)
     * @returns Promise resolving to the generated password string
     */
    private async generatePassword(
        length: number = AppController.DEFAULT_PASSWORD_LENGTH,
    ): Promise<string> {
        const characters = AppController.ALLOWED_CHARACTERS;
        const password = Array.from({ length }, () =>
            characters.charAt(Math.floor(Math.random() * characters.length)),
        ).join('');

        return password;
    }

    /**
     * Validates a password generation request.
     * Checks if the password length is within allowed limits and verifies the authentication token.
     * 
     * @param authHeader - Authorization header containing the JWT token
     * @param email - Email of the user making the request
     * @param length - Optional requested password length
     * @throws Error if validation fails (invalid length or authentication)
     */
    private async validateRequest(
        authHeader: string,
        email: string,
        length?: number,
    ): Promise<void> {
        if (length && length > AppController.MAX_PASSWORD_LENGTH) {
            throw {
                status: HttpStatus.BAD_REQUEST,
                message: `Maximum password length is ${AppController.MAX_PASSWORD_LENGTH}`,
            };
        }

        const token = this.extractToken(authHeader);
        const encryptedEmail = Cripto.encryptEmail(email);
        const tokenSecretKey = await this.dbMain.getKey(encryptedEmail);

        const isValid = await this.userToken.verifyToken(token, tokenSecretKey);

        if (!isValid) {
            throw {
                status: HttpStatus.UNAUTHORIZED,
                message: 'Invalid authentication token',
            };
        }
    }

    /**
     * Validates an administrative request.
     * Verifies that the request is coming from an authorized admin user with a valid token.
     * 
     * @param authHeader - Authorization header containing the JWT token
     * @param email - Email of the user making the admin request
     * @throws Error if the user is not an admin or has invalid authentication
     */
    private async validateAdminRequest(
        authHeader: string,
        email: string
    ): Promise<void> {
        if (email !== this.ADMIN_EMAIL) {
            throw {
                status: HttpStatus.FORBIDDEN,
                message: 'Access denied: Admin privileges required',
            };
        }

        const token = this.extractToken(authHeader);
        const encryptedEmail = Cripto.encryptEmail(email);
        const tokenSecretKey = await this.dbMain.getKey(encryptedEmail);

        const isValid = await this.userToken.verifyToken(token, tokenSecretKey);

        if (!isValid) {
            throw {
                status: HttpStatus.UNAUTHORIZED,
                message: 'Invalid authentication token',
            };
        }
    }

    /**
     * Extracts the JWT token from the Authorization header.
     * Expects a header in the format 'Bearer [token]'.
     * 
     * @param authHeader - Authorization header from the HTTP request
     * @returns The extracted JWT token
     * @throws Error if the header format is invalid
     */
    private extractToken(authHeader: string): string {
        const [bearer, token] = authHeader.split(' ');
        if (bearer !== 'Bearer' || !token) {
            throw {
                status: HttpStatus.UNAUTHORIZED,
                message: 'Invalid authorization header format',
            };
        }
        return token;
    }

    /**
     * Handles errors in a consistent way across all endpoints.
     * Formats error responses with appropriate status codes and messages.
     * 
     * @param res - Express response object for sending the HTTP response
     * @param error - The error object to handle
     * @returns Formatted HTTP response with error details
     */
    private handleError(res: Response, error: any): Response {
        const status = error.status || HttpStatus.INTERNAL_SERVER_ERROR;
        const message = error.message || 'Internal server error';

        return res.status(status).json({
            statusCode: status,
            response: message,
        });
    }
}