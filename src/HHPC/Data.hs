module HHPC.Data where
import HHPC.Error.ParsingError
import Data.Binary.Get
import Network.Socket (Family (AF_INET, AF_INET6))
import Data.Word
import Crypto.Random (getRandomBytes)
import Data.ByteString.Lazy (LazyByteString)
import qualified Data.ByteString.Lazy as BSL 
import qualified Data.ByteString as BS
import qualified Data.ByteString.Builder as BSL
import Data.Bits (xor, (.&.))
import Control.Monad (replicateM)
import HHPC.Error.GeneralError (impossibleError)
import Control.Exception (throw)
import Data.Binary.Put

-- file 4 encoding/decoding 

{-# INLINE stunHeaderByteSize #-}
stunHeaderByteSize :: Int
stunHeaderByteSize  = 20 

{-# INLINE transactionIdByteSize #-}
transactionIdByteSize :: Int
transactionIdByteSize  = 12

{-# INLINE transactionIdBitSize #-}
transactionIdBitSize :: Int
transactionIdBitSize  = 96

{-# INLINE attributeTypeLengthByteSize #-}
attributeTypeLengthByteSize :: Int
attributeTypeLengthByteSize = 4


{-# INLINE magicCookie #-}
magicCookie :: Word32 
magicCookie  = 0x2112A442

{-# INLINE magicCookie16 #-}
magicCookie16 :: Word16 
magicCookie16  = 0x2112


{-# INLINE bindRequestType #-}
bindRequestType :: Word16
bindRequestType  = 0x0001

{-# INLINE bindResponseType #-}
bindResponseType :: Word16
bindResponseType  = 0x0101

{-# INLINE bindRequestLength #-}
bindRequestLength :: Word16
bindRequestLength  = 0x0

{-# INLINE ipv4AddrFamily #-}
ipv4AddrFamily :: Word16
ipv4AddrFamily = 0x01

{-# INLINE ipv6AddrFamily #-}
ipv6AddrFamily :: Word16
ipv6AddrFamily = 0x02

padTo4 :: (Num n, Integral n) => n -> Int 
padTo4 n = (4 - ((fromIntegral n) `mod` 4)) `mod` 4

stunRequest :: BS.ByteString -> LazyByteString
stunRequest tid = runPut $ do
  putWord16be bindRequestType
  putWord16be bindRequestLength
  putWord32be magicCookie
  putByteString tid


data StunHeader = StunHeader 
  { msgType   :: Word16
  , msgLength :: Word16
  , msgCookie :: Word32
  , transId   :: BS.ByteString 
  }
  deriving (Show)

parseHeader :: BS.ByteString -> Either ParsingError StunHeader
parseHeader bytes = eitherParse
  $ runGetOrFail
   (StunHeader <$> getWord16be <*> getWord16be <*> getWord32be <*> getByteString transactionIdByteSize)
    $ BSL.fromStrict bytes 



parseAttributeTL :: LazyByteString -> Either ParsingError TypeLength
parseAttributeTL bytes = eitherParse $ runGetOrFail stunAttributeTLParser bytes 
  where 
    stunAttributeTLParser :: Get TypeLength 
    stunAttributeTLParser = do
      atype <- getWord16be
      alen  <- getWord16be
      return (atype, alen) 


generateTransactionId :: IO BS.ByteString
generateTransactionId = getRandomBytes transactionIdByteSize

concatCookieTransactionId :: BS.ByteString -> BS.ByteString
concatCookieTransactionId tid = (BS.toStrict . BSL.toLazyByteString $ BSL.word32BE magicCookie) <> tid 

xorBytes :: BS.ByteString -> BS.ByteString -> BS.ByteString
xorBytes x y = BS.pack $ BS.zipWith xor x y

convertAddr :: StunAttribute -> MappedAddr
convertAddr (SMappedAddr ma) = ma
convertAddr _                = throw impossibleError 

convertPwdAlgo :: StunAttribute -> PasswordAlgorithm
convertPwdAlgo (SPwdAlgorithms pa ) = pa !! 0 
convertPwdAlgo _                    = throw impossibleError  
  

newtype Username = Username BS.ByteString
  deriving (Show)
  
-- The following is the operation that the client will perform to hash
-- the username:
-- userhash = SHA-256(OpaqueString(username) ":" OpaqueString(realm))
newtype Userhash = Userhash BS.ByteString
  deriving (Show)
  
-- TODO: refer to https://datatracker.ietf.org/doc/html/rfc8489#section-14.5 onward regarding the
-- specifics of implementation. 
newtype MessageIntegrity       = MessageIntegrity       BS.ByteString -- 20 byte hmac-sha1 
  deriving (Show)
-- TODO: actually verify message integrity 

newtype MessageIntegritySHA256 = MessageIntegritySHA256 Word32
  deriving (Show)
  
newtype StunFingerprint        = StunFingerprint        Word32
  deriving (Show)

data ErrorCode = ErrorCode
  { errorClass   :: Word8
  , number       :: Word8  
  , reasonPhrase :: BS.ByteString
  }
  deriving (Show)


-- Presence of the REALM attribute in a request indicates that long-term
-- credentials are being used for authentication.  Presence in certain
-- error responses indicates that the server wishes the client to use a
-- long-term credential in that realm for authentication.
newtype Realm  = Realm BS.ByteString
  deriving (Show)
  
newtype Nounce = Nounce BS.ByteString
 deriving (Show)

data PasswordAlgorithm = PasswordAlgorithm
  { pwdAlgo :: Word16
  , algoLen :: Word16
  , params  :: BS.ByteString
  , algoErr :: String 
  }
  deriving (Show)

-- only present if error-code attribute is 420 
newtype UnknownAttribute = UnknownAttribute Word16
  deriving (Show)
  
newtype Software = Software BS.ByteString
  deriving (Show)
  
type AlternateServer = MappedAddr

newtype AlternateDomain = AlternateDomain BS.ByteString

type Value                = LazyByteString
type Type'                = Word16
type Length               = Word16
type TypeLength           = (Type', Length)
type TotalAttributeLength = Word16
type TypeLengthValue = Type' -> Length -> LazyByteString


 
data MappedAddr = MappedAddr
  { mappedIPFamily  :: Family
  , mappedPort      :: Word16
  , mappedAddr4     :: Maybe Word32
  , mappedAddr6     :: Maybe BS.ByteString
  }
  deriving (Show)
  
newtype XORMappedAddr = XORMappedAddr MappedAddr 
  deriving (Show)
  
-- "In all cases, the XOR operation works on its inputs in network byte order (that is, the
-- order they will be encoded in the message)."
-- read in big endian, return data witin the data record as little endian (ACTUALLY WRONG haskell is is a higher level lang this shit doesnt matter, just put the bin ops in the bag)
type XORed = Bool
type LazyTransactionId = LazyByteString
type TransactionId = BS.ByteString
getMappedAddr :: XORed -> Family -> LazyTransactionId -> Get StunAttribute
getMappedAddr xored AF_INET _ = do 
  port <- getWord16be
  addr <- getWord32be
  let (p, a) = if xored then (port `xor` magicCookie16, addr `xor` magicCookie)
               else          (port, addr) 
  return $ SMappedAddr $ MappedAddr AF_INET p (Just a) Nothing
getMappedAddr xored AF_INET6 tid = do
  port <- getWord16be
  addr <- getByteString 16 
  let (p, a) = if xored then (port `xor` magicCookie16, concatCookieTransactionId (BS.toStrict tid) `xorBytes` addr)
               else          (port , addr)
  return $ SMappedAddr $ MappedAddr AF_INET6 p Nothing $ Just a
getMappedAddr _ af _ = error $ "Illegal address family passed as an arguement: " ++ show af   

parseMappedAddr :: XORed -> LazyTransactionId -> Value -> Either ParsingError StunAttribute
parseMappedAddr xored tid avalue =
  case runGetOrFail getWord16be avalue of
    Left  (_, _, errStr) -> Left $ ParsingError $ "Failed family parsing -> " ++ errStr
    Right (uvalue, _, family) -> parseMappedAddr' uvalue family  
  where
    parseMappedAddr' :: LazyByteString -> Word16 -> Either ParsingError StunAttribute 
    parseMappedAddr' uvalue 0x01 = eitherParse $ runGetOrFail (getMappedAddr xored AF_INET  tid) uvalue 
    parseMappedAddr' uvalue 0x02 = eitherParse $ runGetOrFail (getMappedAddr xored AF_INET6 tid) uvalue
    parseMappedAddr' _      t = error $ "Unexpexted IP version code: " ++ show t 



parseErrorCode :: Length -> Value -> Either ParsingError StunAttribute
parseErrorCode len avalue = eitherParse $ runGetOrFail getErrorCode avalue 
  where
    getErrorCode :: Get StunAttribute
    getErrorCode = do
      skip 2
      cls    <- getWord8
      enum   <- getWord8
      reason <- getByteString $ fromIntegral len - 4
      return $ SErrorCode $ ErrorCode (cls .&. 0x07) enum reason 

parseUnkownAttributes :: Length -> Value -> Either ParsingError StunAttribute
parseUnkownAttributes len avalue = eitherParse $ runGetOrFail getUnknownAttributes avalue   
  where
    getUnknownAttributes :: Get StunAttribute  
    getUnknownAttributes = do
      awords <- replicateM (fromIntegral len `div` 2) (getWord16be)
      let attrs = UnknownAttribute <$> awords 
      return $ SUnknownAttributes attrs 
  
parseSha256 :: Value -> Either ParsingError StunAttribute
parseSha256 avalue = eitherParse $ runGetOrFail
  (SMessageIntegrity256 . MessageIntegritySHA256 <$> getWord32be) avalue


parsePwdAlgorithms :: Length -> Value -> Either ParsingError StunAttribute
parsePwdAlgorithms len avalue =
  let palgos   = recurse avalue (fromIntegral len) 0 []
      errAlgos = filter (not . null . algoErr) palgos in
  if null errAlgos then Right $ SPwdAlgorithms palgos
  else Left $ ParsingError $ foldl' (\acc x -> acc ++ "\n| Failed parsing password algorithm -> " ++ algoErr x) "" errAlgos
  where
    getPasswordAlgorithm :: Get PasswordAlgorithm
    getPasswordAlgorithm = do
      algo   <- getWord16be
      plen   <- getWord16be
      params <- getByteString $ fromIntegral plen
      skip $ padTo4 plen  
      return $ PasswordAlgorithm algo plen params ""

    recurse :: LazyByteString -> Int -> Int -> [PasswordAlgorithm] -> [PasswordAlgorithm]
    recurse uvalue target counter accum
      | counter >= target = accum
      | otherwise = case runGetOrFail getPasswordAlgorithm uvalue of
          Left (_, _, err) -> accum ++ [PasswordAlgorithm 0 0 BS.empty err]
          Right (rest, bread, palgo) ->
            recurse rest target (counter + fromIntegral bread) (accum ++ [palgo])


-- for single field attributes 
parseAttr
  :: Bool
  -> String
  -> Length
  -> Value
  -> AttributeConstructor
  -> Either ParsingError StunAttribute
parseAttr b msg len avalue f =
  if b then Left $ ParsingError msg 
  else eitherParse $ runGetOrFail getAttr avalue 
  where
    getAttr :: Get StunAttribute 
    getAttr = f <$> (getByteString $ fromIntegral len) 
 

type AttributeConstructor = BS.ByteString -> StunAttribute      
data StunAttribute   
  =  SMappedAddr           MappedAddr
  | SUsername              Username
  | SUserhash              Userhash
  | SMessageIntegrity      MessageIntegrity
  | SMessageIntegrity256   MessageIntegritySHA256
  | SErrorCode             ErrorCode
  | SStunFingerprint       StunFingerprint
  | SRealm                 Realm
  | SNounce                Nounce
  | SPwdAlgorithm          PasswordAlgorithm  
  | SPwdAlgorithms         [PasswordAlgorithm]
  | SUnknownAttributes     [UnknownAttribute]
  | SSoftware              Software
  | SAlternateServer       MappedAddr
  | SAlternateDomain       AlternateDomain

parseStunAttribute
  ::  Type'
  -> TransactionId
  -> Length
  -> BS.ByteString
  -> Either ParsingError StunAttribute 
-- mandatory range:                    0x0000 -> 0x7FFF 
parseStunAttribute 0x0001   tid     _   bytes = parseMappedAddr
  False (BSL.fromStrict tid) (BSL.fromStrict bytes)
parseStunAttribute 0x0006 _ len bytes = parseAttr
  (len > 763) "Username length is more than 763 octets" len (BSL.fromStrict bytes) (SUsername . Username)
parseStunAttribute 0x0008 _ len bytes = parseAttr
  (len /= 20) "SHA-1 length is not 20 octets" len (BSL.fromStrict bytes) (SMessageIntegrity . MessageIntegrity)
parseStunAttribute 0x0009 _ len bytes = parseErrorCode len $ BSL.fromStrict bytes 
parseStunAttribute 0x000A _ len bytes = parseUnkownAttributes len $ BSL.fromStrict bytes
parseStunAttribute 0x0014 _ len bytes = parseAttr
  (len > 763) "Realm length is more than 763 octets" len (BSL.fromStrict bytes) (SRealm . Realm)
parseStunAttribute 0x0015 _ len bytes = parseAttr
  (len > 763) "Nounce length is more than 763 octets" len (BSL.fromStrict bytes) (SNounce . Nounce)
parseStunAttribute 0x001C _ _   bytes = parseSha256 (BSL.fromStrict bytes) 
parseStunAttribute 0x001D _ len bytes = parsePwdAlgorithms len $ BSL.fromStrict bytes 
parseStunAttribute 0x001E _ len bytes = parseAttr
  (len /= 32) "Userhash length is not 32 octets" len (BSL.fromStrict bytes) (SUserhash . Userhash)
parseStunAttribute 0x0020 tid     _   bytes = parseMappedAddr True (BSL.fromStrict tid) (BSL.fromStrict bytes) 
-- optional range:                     0x8000 -> 0xFFFF
parseStunAttribute 0x8002 _ len bytes = case parsePwdAlgorithms len $ BSL.fromStrict bytes of
  Left err -> Left err
  Right pa -> Right . SPwdAlgorithm $ convertPwdAlgo pa 
parseStunAttribute 0x8003 _ len bytes = parseAttr
  (len > 255) "Alternate-Domain length is more than 255 octets" len (BSL.fromStrict bytes) (SAlternateDomain . AlternateDomain) 
parseStunAttribute 0x8022 _ len bytes = parseAttr
  (len >  764) "Software attribute length is more than 764 bytes" len (BSL.fromStrict bytes) (SSoftware . Software)
parseStunAttribute 0x8023 tid _   bytes = case parseMappedAddr False (BSL.fromStrict tid) (BSL.fromStrict bytes) of
  Left err -> Left err
  Right ma -> Right . SAlternateServer $ convertAddr  ma 
parseStunAttribute 0x8028 _ _   bytes = eitherParse . runGetOrFail (SStunFingerprint . StunFingerprint <$> getWord32be) $ BSL.fromStrict bytes 
parseStunAttribute _      _       _   _     = Left $ ParsingError ""


-- TODO: consider stun usages - https://datatracker.ietf.org/doc/html/rfc8489?utm_source=chatgpt.com#section-13
