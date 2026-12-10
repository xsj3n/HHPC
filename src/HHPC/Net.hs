{-# LANGUAGE GADTs #-}
module HHPC.Net where
import HHPC.Data
import HHPC.Error.GeneralError
import Network.Socket
import Control.Exception (try)
import Control.Exception.Base (IOException)
import Data.Maybe (listToMaybe)
import Data.ByteString.Lazy (LazyByteString, fromStrict)
import Data.ByteString
import qualified Data.ByteString as BS 
import Data.Word (Word16)
import Control.Exception (throwIO)
import Network.Socket.ByteString (sendAll, recv)
import Control.Monad (when)
import Data.Binary.Get (runGet)
import HHPC.Error.ParsingError (ParsingError)
import Control.Monad.Except (ExceptT)


hints :: AddrInfo
hints = defaultHints
 { addrFamily = AF_INET
 , addrSocketType = Datagram 
 }

stunServerNames :: [HostName]
stunServerNames =
  [ "stun1.l.google.com",
    "stun2.l.google.com",
    "stun3.l.google.com",
    "stun4.l.google.com"
  ]

-- TODO: exmaine error handling again 
resolve :: [HostName] -> IO [AddrInfo]
resolve [] = throwIO $ userError "Failed to resolve STUN server domain names." 
resolve (x:xs) = do
  result <- try (getAddrInfo (Just hints) (Just x) (Just "19302")) :: IO (Either IOException  [AddrInfo]) 
  case result of 
    Left  _ -> resolve xs
    Right r -> return r               
      
resolveStunAddrs :: IO AddrInfo
resolveStunAddrs = do
  addr <- resolve stunServerNames  
  case (listToMaybe addr) of
      Nothing -> throwIO impossibleError 
      Just a -> return a



recvUntil :: Socket -> Int -> IO ByteString
recvUntil sock target = recvUntil' target BS.empty 
  where
  recvUntil' :: Int -> ByteString -> IO ByteString
  recvUntil' bytesLeft acc = do
    bytes <- recv sock bytesLeft 
    let b   = acc <> bytes
        len = BS.length b  
    if len == target then return b
    else recvUntil' (target - len) b   
  
recvAttributes
  :: Socket
  -> TotalAttributeLength
  -> ByteString
  -> ExceptT Either ParsingError IO [StunAttribute]
recvAttributes sock totalLen tid = recvTLVs 0 [] totalLen
  where
    recvTLVs :: Word16 -> [StunAttribute] -> TotalAttributeLength -> ExceptT Either ParsingError IO [StunAttribute]
    recvTLVs bytesRead accu endLen = do    
      atlresponse <- recvUntil sock attributeTypeLengthByteSize
      case parseAttributeTL $ fromStrict atlresponse of 
        Left e -> Left e
        Right (atype, alen) -> do
          vresponse  <- recvUntil sock $ fromIntegral alen
          if bytesRead == endLen then return accu
          else do getStunAttribute atype tid alen

mkStunRequest :: IO () -- should return address 
mkStunRequest = do
  addr <- resolveStunAddrs
  sock <- socket (addrFamily addr) (addrSocketType addr) (addrProtocol addr)
  tid <- generateTransactionId
  connect sock $ addrAddress addr
  sendAll sock $ stunRequest tid 

  hresponse <- recv sock stunHeaderByteSize
  let (mtype, totalLen, ckie, rtid) = runGet stunHeaderParser $ BSL.fromStrict hresponse
  when (ckie /= magicCookie || rtid /= tid) $ throwIO $ userError "Bad request, transaction id or cookie is incorrect"
  when (mtype /= bindResponseType) $ throwIO $ userError "Bad request, message type is invalid"

  attrs <- recvAttributes sock totalLen
  return ()  
  


   
