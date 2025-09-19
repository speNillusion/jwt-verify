/**
 * Interface representing a user entity in the system.
 * Contains all user-related data stored in the database.
 */
export interface IUser {
  /** Secret key used for token generation and validation */
  tokenSecretKey?: any;
  /** Unique identifier for the user */
  id?: string;
  /** User's full name */
  name: string;
  /** User's email address (will be encrypted before storage) */
  email: string;
  /** User's password (will be encrypted before storage) */
  pass: string;
  /** Timestamp when the user was created */
  createdAt?: Date;
  /** Timestamp when the user was last updated */
  updatedAt?: Date;
}

/**
 * Standard response interface for user-related operations.
 * Used to maintain consistent API responses throughout the application.
 */
export interface IUserResponse {
  /** HTTP status code of the response */
  statusCode: number;
  /** Human-readable message describing the result of the operation */
  message: string;
  /** Optional access token returned on successful authentication */
  acessToken?: string;
  /** Optional data payload containing operation results */
  data?: any;
  /** Optional array of error messages when operation fails */
  errors?: string[];
}

/**
 * Specialized response interface for login operations.
 * Extends the standard response interface with authentication tokens.
 */
export interface ILoginResponse extends IUserResponse {
  /** JWT access token for authenticated API requests */
  accessToken?: string;
  /** JWT refresh token for obtaining new access tokens */
  refreshToken: string;
  /** Indicates whether the login attempt was successful */
  valid: boolean;
}